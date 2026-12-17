package org.b2code;

import jakarta.ws.rs.core.Application;
import jakarta.ws.rs.core.Link;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import jakarta.ws.rs.core.Variant;
import jakarta.ws.rs.ext.RuntimeDelegate;

import java.net.URI;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/**
 * Lightweight JAX-RS {@link RuntimeDelegate} for unit tests running outside Quarkus/RESTEasy
 * so {@link jakarta.ws.rs.core.Cookie}, {@link jakarta.ws.rs.core.NewCookie},
 * {@link jakarta.ws.rs.core.UriBuilder}, and {@link Response} work reliably in any test order
 * without triggering Mockito nested-stubbing errors inside static initializers.
 */
public final class TestJaxRsRuntimeDelegate extends RuntimeDelegate {

    private static volatile boolean installed = false;

    private TestJaxRsRuntimeDelegate() {
    }

    public static synchronized void install() {
        if (installed) {
            return;
        }
        RuntimeDelegate.setInstance(new TestJaxRsRuntimeDelegate());
        installed = true;
    }

    @Override
    public <T> HeaderDelegate<T> createHeaderDelegate(Class<T> type) {
        return new HeaderDelegate<>() {
            @Override
            public T fromString(String value) {
                return null;
            }

            @Override
            public String toString(T value) {
                return String.valueOf(value);
            }
        };
    }

    @Override
    public UriBuilder createUriBuilder() {
        StringBuilder path = new StringBuilder();
        UriBuilder ub = mock(UriBuilder.class,
                withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
        when(ub.uri(any(URI.class))).thenAnswer(u -> {
            URI uri = u.getArgument(0);
            path.setLength(0);
            if (uri != null && uri.getPath() != null) {
                path.append(uri.getPath());
            }
            return ub;
        });
        when(ub.path(anyString())).thenAnswer(p -> {
            String seg = p.getArgument(0);
            if (seg != null && !seg.isEmpty()) {
                if (!path.isEmpty() && path.charAt(path.length() - 1) == '/' && seg.startsWith("/")) {
                    path.append(seg.substring(1));
                } else if (!path.isEmpty() && path.charAt(path.length() - 1) != '/' && !seg.startsWith("/")) {
                    path.append('/').append(seg);
                } else {
                    path.append(seg);
                }
            }
            return ub;
        });
        when(ub.build(any(Object[].class))).thenAnswer(b -> URI.create(!path.isEmpty() ? path.toString() : "/"));
        when(ub.build()).thenAnswer(b -> URI.create(!path.isEmpty() ? path.toString() : "/"));
        return ub;
    }

    @Override
    public Response.ResponseBuilder createResponseBuilder() {
        AtomicInteger status = new AtomicInteger(200);
        AtomicReference<Object> entity = new AtomicReference<>();
        MultivaluedMap<String, Object> headers = new MultivaluedHashMap<>();

        Response.ResponseBuilder builder = mock(Response.ResponseBuilder.class,
                withSettings().strictness(org.mockito.quality.Strictness.LENIENT)
                        .defaultAnswer(org.mockito.Answers.RETURNS_SELF));
        when(builder.status(anyInt())).thenAnswer(i -> {
            status.set(i.getArgument(0));
            return builder;
        });
        when(builder.status(any(Response.StatusType.class))).thenAnswer(i -> {
            Response.StatusType st = i.getArgument(0);
            status.set(st.getStatusCode());
            return builder;
        });
        when(builder.entity(any())).thenAnswer(i -> {
            entity.set(i.getArgument(0));
            return builder;
        });
        when(builder.header(anyString(), any())).thenAnswer(i -> {
            headers.add(i.getArgument(0), i.getArgument(1));
            return builder;
        });
        when(builder.build()).thenAnswer(i -> {
            Response response = mock(Response.class,
                    withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
            int code = status.get();
            Response.Status statusEnum = Response.Status.fromStatusCode(code);
            when(response.getStatus()).thenReturn(code);
            when(response.getStatusInfo()).thenReturn(statusEnum != null ? statusEnum : Response.Status.OK);
            when(response.getEntity()).thenReturn(entity.get());
            when(response.getHeaders()).thenReturn(headers);
            when(response.getHeaderString(anyString())).thenAnswer(hInv -> {
                Object val = headers.getFirst(hInv.getArgument(0));
                return val != null ? val.toString() : null;
            });
            return response;
        });
        return builder;
    }

    @Override
    public Variant.VariantListBuilder createVariantListBuilder() {
        throw new UnsupportedOperationException();
    }

    @Override
    public <T> T createEndpoint(Application application, Class<T> endpointType) {
        throw new UnsupportedOperationException();
    }

    @Override
    public Link.Builder createLinkBuilder() {
        throw new UnsupportedOperationException();
    }

    @Override
    public jakarta.ws.rs.SeBootstrap.Configuration.Builder createConfigurationBuilder() {
        throw new UnsupportedOperationException();
    }

    @Override
    public java.util.concurrent.CompletionStage<jakarta.ws.rs.SeBootstrap.Instance> bootstrap(
            Application application, jakarta.ws.rs.SeBootstrap.Configuration configuration) {
        throw new UnsupportedOperationException();
    }

    @Override
    public java.util.concurrent.CompletionStage<jakarta.ws.rs.SeBootstrap.Instance> bootstrap(
            Class<? extends Application> clazz, jakarta.ws.rs.SeBootstrap.Configuration configuration) {
        throw new UnsupportedOperationException();
    }

    @Override
    public jakarta.ws.rs.core.EntityPart.Builder createEntityPartBuilder(String partName) {
        throw new UnsupportedOperationException();
    }
}
