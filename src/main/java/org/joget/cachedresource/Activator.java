package org.joget.cachedresource;

import java.util.ArrayList;
import java.util.Collection;
import org.osgi.framework.BundleActivator;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;

/**
 * REFERENCE: [OSS-official] jogetoss repo-template Activator.
 * stop() must unregister every registration start() made, with a null guard —
 * an asymmetric Activator leaves ghost services after a redeploy.
 */
public class Activator implements BundleActivator {

    protected Collection<ServiceRegistration<?>> registrationList;

    @Override
    public void start(BundleContext context) {
        registrationList = new ArrayList<>();
        registrationList.add(context.registerService(
                CachedAppResource.class.getName(), new CachedAppResource(), null));
    }

    @Override
    public void stop(BundleContext context) {
        if (registrationList != null) {
            for (ServiceRegistration<?> registration : registrationList) {
                registration.unregister();
            }
        }
    }
}
