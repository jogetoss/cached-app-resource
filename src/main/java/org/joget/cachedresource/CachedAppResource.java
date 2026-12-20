package org.joget.cachedresource;

import jakarta.servlet.ServletException;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.ServletResponseWrapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.joget.apps.app.dao.AppResourceDao;
import org.joget.apps.app.dao.EnvironmentVariableDao;
import org.joget.apps.app.model.AppDefinition;
import org.joget.apps.app.model.AppResource;
import org.joget.apps.app.model.EnvironmentVariable;
import org.joget.apps.app.service.AppPluginUtil;
import org.joget.apps.app.service.AppResourceUtil;
import org.joget.apps.app.service.AppUtil;
import org.joget.apps.userview.model.Permission;
import org.joget.commons.util.LogUtil;
import org.joget.plugin.base.ExtDefaultPlugin;
import org.joget.plugin.base.Plugin;
import org.joget.plugin.base.PluginManager;
import org.joget.plugin.base.PluginProperty;
import org.joget.plugin.base.PluginWebSupport;
import org.joget.plugin.property.service.PropertyUtil;
import org.joget.workflow.model.service.WorkflowUserManager;

/**
 * Serves an app's App Resources with cache validators and safer headers.
 *
 * URL: /jw/web/json/app/{appId}/{version}/plugin/org.joget.cachedresource.CachedAppResource/service?file={name}[&h={hash}]
 *
 * Joget's own /web/app/{appId}/resources/{file} sends no ETag or Last-Modified, ignores conditional
 * requests and serves HTML inline on the Joget origin. This service reads the same files, runs the same
 * per-resource Permission plugin, and adds:
 *  - a weak ETag (SHA-256 of the content; weak so Tomcat still gzips) and Last-Modified, answering If-None-Match / If-Modified-Since with 304;
 *  - Cache-Control "private, no-cache" (gated) or "public, no-cache" (public resource), or
 *    "max-age=31536000, immutable" when h is a prefix (8+ hex) of the content's SHA-256;
 *  - X-Content-Type-Options nosniff and CSP frame-ancestors 'self';
 *  - a CSP sandbox (opaque origin) for HTML, SVG and XML unless the file is listed in the app
 *    environment variable "cachedResourceSameOrigin" (comma-separated file names).
 * Cross-site requests (Origin of another host, or Sec-Fetch-Site: cross-site) are refused.
 */
public class CachedAppResource extends ExtDefaultPlugin implements PluginWebSupport {

    static final String MESSAGES = "messages/CachedAppResource";
    static final String JSON_FILTER = "org.joget.apps.app.web.JsonResponseFilter";
    static final String SAME_ORIGIN_VARIABLE = "cachedResourceSameOrigin";
    static final String SANDBOX = "sandbox allow-scripts allow-forms allow-popups allow-downloads";
    // No path separators, control characters or '%': Joget's upload never stores a name with '%'
    // (AppResourceUtil.sanitizeFileName), and AppResourceUtil.getFile URL-decodes the name again,
    // so a '%' could otherwise turn into a separator or ".." after this check.
    static final Pattern SAFE_NAME = Pattern.compile("[^/\\\\%\\x00-\\x1f]{1,255}");
    static final Pattern HASH = Pattern.compile("[0-9a-fA-F]{8,64}");
    static final Set<String> ACTIVE_TYPES = new HashSet<>(Arrays.asList(
            "html", "htm", "xhtml", "shtml", "svg", "svgz", "xml", "xsl", "xslt", "mht", "mhtml"));
    static final Set<String> TEXT_TYPES = new HashSet<>(Arrays.asList(
            "application/javascript", "text/javascript", "application/json", "application/xml",
            "image/svg+xml", "application/xhtml+xml"));
    static final int MAX_HASHES = 500;

    /** key: path|size|mtime -> hex SHA-256; bounded, cleared when full. */
    static final Map<String, String> HASHES = new ConcurrentHashMap<>();

    @Override
    public String getName() {
        return "Cached App Resource";
    }

    public String getLabel() {
        return AppPluginUtil.getMessage("cachedResource.label", getClassName(), MESSAGES);
    }

    public String getPropertyOptions() {
        return AppUtil.readPluginResource(getClassName(), "/properties/cachedAppResource.json", null, true, MESSAGES);
    }

    @Override
    public String getVersion() {
        return "9.0.0";
    }

    @Override
    public String getDescription() {
        return "Serves App Resources with ETag, Last-Modified, 304 responses and a sandbox for HTML, SVG and XML.";
    }

    @Override
    public PluginProperty[] getPluginProperties() {
        return null;
    }

    @Override
    public Object execute(Map properties) {
        return null;
    }

    @Override
    public void webService(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String method = request.getMethod();
        boolean head = "HEAD".equalsIgnoreCase(method);
        if (!head && !"GET".equalsIgnoreCase(method)) {
            fail(response, HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return;
        }
        if (crossSite(request)) {
            fail(response, HttpServletResponse.SC_FORBIDDEN);
            return;
        }

        String fileName = request.getParameter("file");
        AppDefinition appDef = AppUtil.getCurrentAppDefinition();
        if (appDef == null || fileName == null || !SAFE_NAME.matcher(fileName).matches()
                || fileName.contains("..") || fileName.startsWith(".")) {
            fail(response, HttpServletResponse.SC_NOT_FOUND);
            return;
        }

        AppResourceDao dao = (AppResourceDao) AppUtil.getApplicationContext().getBean("appResourceDao");
        AppResource resource = dao.loadById(fileName, appDef);
        Boolean isPublic = resource == null ? null : authorize(resource, request);
        if (isPublic == null) {
            // same answer for "no such file" and "not allowed", as Joget's own resource URL gives
            fail(response, HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        File file;
        try {
            file = AppResourceUtil.getFile(appDef.getAppId(), appDef.getVersion().toString(), fileName);
        } catch (RuntimeException e) {
            file = null; // SecurityUtil.normalizedFileName refused the name
        }
        if (file != null && !insideResourceFolder(file, appDef)) {
            file = null;
        }
        if (file == null) {
            fail(response, HttpServletResponse.SC_NOT_FOUND);
            return;
        }

        String hash = contentHash(file);
        String etag = "\"" + hash + "\"";
        long lastModified = file.lastModified() / 1000 * 1000;
        String h = request.getParameter("h");
        boolean immutable = h != null && HASH.matcher(h).matches() && hash.startsWith(h.toLowerCase(Locale.ROOT));

        String ext = fileName.contains(".") ? fileName.substring(fileName.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT) : "";
        String contentType = request.getServletContext().getMimeType(fileName);
        if (contentType == null) {
            contentType = "application/octet-stream";
        }
        if ((contentType.startsWith("text/") || TEXT_TYPES.contains(contentType)) && !contentType.contains("charset")) {
            contentType += ";charset=UTF-8";
        }

        // weak: Tomcat (noCompressionStrongETag, default true) does not gzip a response with a strong ETag
        response.setHeader("ETag", "W/" + etag);
        response.setDateHeader("Last-Modified", lastModified);
        response.setHeader("Cache-Control", (isPublic ? "public" : "private")
                + (immutable ? ", max-age=31536000, immutable" : ", no-cache"));
        response.setHeader("X-Content-Type-Options", "nosniff");
        boolean sandbox = (ACTIVE_TYPES.contains(ext) || contentType.contains("html") || contentType.contains("xml"))
                && !sameOriginAllowed(appDef, fileName);
        response.setHeader("Content-Security-Policy", (sandbox ? SANDBOX + "; " : "") + "frame-ancestors 'self'");
        String encoded = URLEncoder.encode(fileName, StandardCharsets.UTF_8).replace("+", "%20");
        response.setHeader("Content-Disposition", "inline; filename=\"" + encoded + "\"; filename*=UTF-8''" + encoded);

        if (notModified(request, etag, lastModified)) {
            response.setStatus(HttpServletResponse.SC_NOT_MODIFIED);
            return;
        }

        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType(contentType);
        response.setContentLengthLong(file.length());
        if (head) {
            return;
        }
        try (InputStream in = new FileInputStream(file); ServletOutputStream out = response.getOutputStream()) {
            in.transferTo(out);
            out.flush();
        }
    }

    /** Joget's own resource check (AppWebController.downloadAppResource): null = refused, else whether public. */
    static Boolean authorize(AppResource resource, HttpServletRequest request) {
        try {
            Map<String, Object> value = PropertyUtil.getPropertiesValueFromJson(resource.getPermissionProperties());
            if (!(value.get("permission") instanceof Map) || !((Map) value.get("permission")).containsKey("className")) {
                return null;
            }
            Map permission = (Map) value.get("permission");
            String className = String.valueOf(permission.get("className"));
            if (className.isEmpty()) {
                return Boolean.TRUE;
            }
            PluginManager pm = (PluginManager) AppUtil.getApplicationContext().getBean("pluginManager");
            Plugin plugin = pm.getPlugin(className);
            if (!(plugin instanceof Permission)) {
                return null;
            }
            WorkflowUserManager wum = (WorkflowUserManager) AppUtil.getApplicationContext().getBean("workflowUserManager");
            Permission p = (Permission) plugin;
            p.setProperties((Map) permission.get("properties"));
            p.setCurrentUser(wum.getCurrentUser());
            p.setRequestParameters(request.getParameterMap());
            return p.isAuthorize() ? Boolean.FALSE : null;
        } catch (Exception e) {
            LogUtil.error(CachedAppResource.class.getName(), e, "Permission check failed for " + resource.getId());
            return null;
        }
    }

    static boolean sameOriginAllowed(AppDefinition appDef, String fileName) {
        try {
            EnvironmentVariableDao dao = (EnvironmentVariableDao) AppUtil.getApplicationContext().getBean("environmentVariableDao");
            EnvironmentVariable v = dao.loadById(SAME_ORIGIN_VARIABLE, appDef);
            if (v == null || v.getValue() == null) {
                return false;
            }
            for (String s : v.getValue().split(",")) {
                if (s.trim().equals(fileName)) {
                    return true;
                }
            }
        } catch (Exception e) {
            LogUtil.error(CachedAppResource.class.getName(), e, "Cannot read " + SAME_ORIGIN_VARIABLE);
        }
        return false;
    }

    static boolean crossSite(HttpServletRequest request) {
        if ("cross-site".equalsIgnoreCase(request.getHeader("Sec-Fetch-Site"))) {
            return true;
        }
        String origin = request.getHeader("Origin");
        if (origin == null || origin.isEmpty() || "null".equals(origin)) {
            return false;
        }
        try {
            return !request.getServerName().equalsIgnoreCase(new URI(origin).getHost());
        } catch (Exception e) {
            return true;
        }
    }

    static boolean notModified(HttpServletRequest request, String etag, long lastModified) {
        String inm = request.getHeader("If-None-Match");
        if (inm != null) {
            for (String tag : inm.split(",")) {
                String t = tag.trim();
                if (t.startsWith("W/")) {
                    t = t.substring(2);
                }
                if (t.equals(etag) || t.equals("*")) {
                    return true;
                }
            }
            return false;
        }
        try {
            long ims = request.getDateHeader("If-Modified-Since");
            return ims != -1 && lastModified <= ims;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** The resolved file must sit directly in this app version's resource folder. */
    static boolean insideResourceFolder(File file, AppDefinition appDef) {
        try {
            File folder = new File(AppResourceUtil.getBaseDirectory(),
                    appDef.getAppId() + File.separator + appDef.getVersion()).getCanonicalFile();
            File parent = file.getCanonicalFile().getParentFile();
            return parent != null && parent.equals(folder);
        } catch (IOException e) {
            return false;
        }
    }

    static String contentHash(File file) throws IOException {
        String key = file.getAbsolutePath() + "|" + file.length() + "|" + file.lastModified();
        String hash = HASHES.get(key);
        if (hash != null) {
            return hash;
        }
        try (InputStream in = new FileInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) {
                md.update(buf, 0, n);
            }
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest()) {
                sb.append(String.format("%02x", b));
            }
            hash = sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        if (HASHES.size() >= MAX_HASHES) {
            HASHES.clear();
        }
        HASHES.put(key, hash);
        return hash;
    }

    /** Errors bypass JsonResponseFilter's JSON body: set on the response it wraps. */
    static void fail(HttpServletResponse response, int status) throws IOException {
        HttpServletResponse target = response;
        ServletResponse cur = response;
        while (cur instanceof ServletResponseWrapper) {
            ServletResponse inner = ((ServletResponseWrapper) cur).getResponse();
            if (cur.getClass().getName().startsWith(JSON_FILTER) && inner instanceof HttpServletResponse) {
                target = (HttpServletResponse) inner;
                break;
            }
            cur = inner;
        }
        target.setStatus(status);
        target.setHeader("Cache-Control", "no-store");
        target.setContentType("text/plain;charset=UTF-8");
        target.getWriter().write(status == 404 ? "Not found" : status == 403 ? "Forbidden" : "Not allowed");
    }
}
