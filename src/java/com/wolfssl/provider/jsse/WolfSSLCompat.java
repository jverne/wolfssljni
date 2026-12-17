/* WolfSSLCompat.java
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

package com.wolfssl.provider.jsse;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

/**
 * Compatibility helpers for runtimes whose javax.net.ssl and java.lang
 * classes are older than the ones wolfJSSE was written against.
 *
 * Several javax.net.ssl methods were added in JDK 8 and, on Android, in
 * API level 24:
 *
 *     SSLParameters.get/setServerNames()
 *     SSLParameters.get/setSNIMatchers()
 *     SSLParameters.get/setUseCipherSuitesOrder()
 *     SSLParameters.getEndpointIdentificationAlgorithm()
 *     SSLSocket.getHandshakeSession()
 *     SSLEngine.getHandshakeSession()
 *
 * Calling any of them directly on a runtime that does not have them fails
 * with NoSuchMethodError, and leaves the calling class unable to be verified
 * ahead of time. They are called here through reflection instead, so no
 * wolfJSSE class holds a direct reference to a method that may be missing.
 * Each helper returns null (or the stated default) when the method is not
 * available, which is the same result an application would see from a
 * platform that does not support the feature.
 *
 * This class also provides replacements for String.join() (Android API 26).
 *
 * The javax.net.ssl TYPES used by wolfJSSE (SNIHostName, SNIServerName,
 * SNIMatcher, ExtendedSSLSession, X509ExtendedTrustManager) are not handled
 * here. On a runtime that does not provide them they must be supplied on the
 * class path (see compat/api23 in the SOP-FIPS-Provider project).
 *
 * @author wolfSSL
 */
final class WolfSSLCompat {

    private static final Method SP_GET_SERVER_NAMES =
        findMethod(SSLParameters.class, "getServerNames");
    private static final Method SP_SET_SERVER_NAMES =
        findMethod(SSLParameters.class, "setServerNames", List.class);
    private static final Method SP_GET_SNI_MATCHERS =
        findMethod(SSLParameters.class, "getSNIMatchers");
    private static final Method SP_SET_SNI_MATCHERS =
        findMethod(SSLParameters.class, "setSNIMatchers", Collection.class);
    private static final Method SP_GET_CS_ORDER =
        findMethod(SSLParameters.class, "getUseCipherSuitesOrder");
    private static final Method SP_SET_CS_ORDER =
        findMethod(SSLParameters.class, "setUseCipherSuitesOrder",
                   boolean.class);
    private static final Method SP_GET_ENDPOINT_ID =
        findMethod(SSLParameters.class, "getEndpointIdentificationAlgorithm");
    private static final Method SOCK_GET_HANDSHAKE_SESSION =
        findMethod(SSLSocket.class, "getHandshakeSession");
    private static final Method ENGINE_GET_HANDSHAKE_SESSION =
        findMethod(SSLEngine.class, "getHandshakeSession");

    private WolfSSLCompat() { }

    private static Method findMethod(Class<?> cls, String name,
        Class<?>... args) {

        try {
            return cls.getMethod(name, args);
        } catch (NoSuchMethodException | SecurityException e) {
            return null;
        }
    }

    /**
     * Invoke a reflected method. Runtime exceptions thrown by the target
     * method are rethrown as is, so callers see the same exception they
     * would from a direct call.
     */
    private static Object call(Method m, Object obj, Object... args) {
        try {
            return m.invoke(obj, args);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException)cause;
            }
            if (cause instanceof Error) {
                throw (Error)cause;
            }
            throw new IllegalStateException(cause);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @return true if SSLParameters on this runtime supports SNI server
     *         names and matchers.
     */
    static boolean sslParametersHasSni() {
        return (SP_GET_SERVER_NAMES != null);
    }

    /**
     * SSLParameters.getServerNames(), or null if not supported.
     *
     * @param p SSLParameters to read from
     * @return list of server names, or null if none set or not supported
     */
    @SuppressWarnings("unchecked")
    static List<SNIServerName> getServerNames(SSLParameters p) {
        if (p == null || SP_GET_SERVER_NAMES == null) {
            return null;
        }
        return (List<SNIServerName>)call(SP_GET_SERVER_NAMES, p);
    }

    /**
     * SSLParameters.setServerNames(), no-op if not supported.
     *
     * @param p SSLParameters to set on
     * @param names server names to set
     */
    static void setServerNames(SSLParameters p, List<SNIServerName> names) {
        if (p == null || SP_SET_SERVER_NAMES == null) {
            return;
        }
        call(SP_SET_SERVER_NAMES, p, names);
    }

    /**
     * SSLParameters.getSNIMatchers(), or null if not supported.
     *
     * @param p SSLParameters to read from
     * @return collection of SNI matchers, or null if none set or not
     *         supported
     */
    @SuppressWarnings("unchecked")
    static Collection<SNIMatcher> getSNIMatchers(SSLParameters p) {
        if (p == null || SP_GET_SNI_MATCHERS == null) {
            return null;
        }
        return (Collection<SNIMatcher>)call(SP_GET_SNI_MATCHERS, p);
    }

    /**
     * SSLParameters.setSNIMatchers(), no-op if not supported.
     *
     * @param p SSLParameters to set on
     * @param matchers SNI matchers to set
     */
    static void setSNIMatchers(SSLParameters p,
        Collection<SNIMatcher> matchers) {

        if (p == null || SP_SET_SNI_MATCHERS == null) {
            return;
        }
        call(SP_SET_SNI_MATCHERS, p, matchers);
    }

    /**
     * SSLParameters.getUseCipherSuitesOrder().
     *
     * @param p SSLParameters to read from
     * @param dflt value to return if not supported
     * @return cipher suite order setting, or dflt if not supported
     */
    static boolean getUseCipherSuitesOrder(SSLParameters p, boolean dflt) {
        if (p == null || SP_GET_CS_ORDER == null) {
            return dflt;
        }
        return ((Boolean)call(SP_GET_CS_ORDER, p)).booleanValue();
    }

    /**
     * SSLParameters.setUseCipherSuitesOrder(), no-op if not supported.
     *
     * @param p SSLParameters to set on
     * @param order value to set
     */
    static void setUseCipherSuitesOrder(SSLParameters p, boolean order) {
        if (p == null || SP_SET_CS_ORDER == null) {
            return;
        }
        call(SP_SET_CS_ORDER, p, Boolean.valueOf(order));
    }

    /**
     * SSLParameters.getEndpointIdentificationAlgorithm(), or null if not
     * supported. Platforms without this method have no way for an application
     * to request endpoint identification through SSLParameters, so null is
     * the same value an application on that platform would have set.
     *
     * @param p SSLParameters to read from
     * @return endpoint identification algorithm, or null
     */
    static String getEndpointIdentificationAlgorithm(SSLParameters p) {
        if (p == null) {
            return null;
        }
        if (p instanceof WolfSSLParameters) {
            /* Declared by WolfSSLParameters itself, always available */
            return ((WolfSSLParameters)p).getEndpointIdentificationAlgorithm();
        }
        if (SP_GET_ENDPOINT_ID == null) {
            return null;
        }
        return (String)call(SP_GET_ENDPOINT_ID, p);
    }

    /**
     * Endpoint identification algorithm for a socket. wolfJSSE sockets
     * are read from internal parameters, since a platform SSLParameters
     * without getEndpointIdentificationAlgorithm() (Android API 23) can not
     * carry the value and would silently disable hostname verification.
     *
     * @param s socket
     * @param exported SSLParameters exported from socket, used for
     *        non-wolfJSSE sockets
     * @return endpoint identification algorithm, or null
     */
    static String getEndpointIdentificationAlgorithm(SSLSocket s,
        SSLParameters exported) {

        if (s instanceof WolfSSLSocket) {
            return ((WolfSSLSocket)s).getEndpointIdAlgorithmInternal();
        }
        return getEndpointIdentificationAlgorithm(exported);
    }

    /**
     * Endpoint identification algorithm for an engine. See socket variant.
     *
     * @param e engine
     * @param exported SSLParameters exported from engine, used for
     *        non-wolfJSSE engines
     * @return endpoint identification algorithm, or null
     */
    static String getEndpointIdentificationAlgorithm(SSLEngine e,
        SSLParameters exported) {

        if (e instanceof WolfSSLEngine) {
            return ((WolfSSLEngine)e).getEndpointIdAlgorithmInternal();
        }
        return getEndpointIdentificationAlgorithm(exported);
    }

    /**
     * SSLSocket.getHandshakeSession(), or null if not supported.
     *
     * @param s socket to get handshake session from
     * @return handshake session, or null
     */
    static SSLSession getHandshakeSession(SSLSocket s) {
        if (s == null) {
            return null;
        }
        if (s instanceof WolfSSLSocket) {
            /* Declared by WolfSSLSocket itself, always available */
            return ((WolfSSLSocket)s).getHandshakeSession();
        }
        if (SOCK_GET_HANDSHAKE_SESSION == null) {
            return null;
        }
        return (SSLSession)call(SOCK_GET_HANDSHAKE_SESSION, s);
    }

    /**
     * SSLEngine.getHandshakeSession(), or null if not supported.
     *
     * @param e engine to get handshake session from
     * @return handshake session, or null
     */
    static SSLSession getHandshakeSession(SSLEngine e) {
        if (e == null) {
            return null;
        }
        if (e instanceof WolfSSLEngine) {
            /* Declared by WolfSSLEngine itself, always available */
            return ((WolfSSLEngine)e).getHandshakeSession();
        }
        if (ENGINE_GET_HANDSHAKE_SESSION == null) {
            return null;
        }
        return (SSLSession)call(ENGINE_GET_HANDSHAKE_SESSION, e);
    }

    /**
     * Replacement for String.join(), added in Android API 26.
     *
     * @param delimiter delimiter placed between elements
     * @param elements elements to join
     * @return joined string
     */
    static String join(CharSequence delimiter,
        Iterable<? extends CharSequence> elements) {

        StringBuilder sb = new StringBuilder();
        Iterator<? extends CharSequence> it = elements.iterator();

        while (it.hasNext()) {
            sb.append(it.next());
            if (it.hasNext()) {
                sb.append(delimiter);
            }
        }

        return sb.toString();
    }

    /**
     * Replacement for String.join(), added in Android API 26.
     *
     * @param delimiter delimiter placed between elements
     * @param elements elements to join
     * @return joined string
     */
    static String join(CharSequence delimiter, CharSequence... elements) {
        StringBuilder sb = new StringBuilder();

        for (int i = 0; i < elements.length; i++) {
            sb.append(elements[i]);
            if (i < elements.length - 1) {
                sb.append(delimiter);
            }
        }

        return sb.toString();
    }
}
