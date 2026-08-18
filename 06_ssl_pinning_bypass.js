'use strict';
/*
 * Example 06 - SSL/TLS Pinning Bypass
 * ===================================
 * Purpose:  Disable certificate pinning so a proxy (Burp/mitmproxy)
 *           can intercept HTTPS traffic.
 * Usage:    frida -U -f com.example.app -l 06_ssl_pinning_bypass.js
 * Note:     Combine with:  adb shell settings put global http_proxy 127.0.0.1:8080
 *           Or use a transparent proxy. Modern apps may need native hooks too.
 */

function bypassJavaPinning() {
    if (!Java.available) return;
    Java.perform(function () {
        console.log("[*] Bypassing Java-layer pinning...");

        const SSLContext = Java.use("javax.net.ssl.SSLContext");
        const TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");

        // TrustManagerImpl.verifyChain -> return a valid chain
        TrustManagerImpl.verifyChain.implementation = function () {
            console.log("[+] verifyChain bypassed");
            return this.verifyChainImpl.apply(this, arguments);
        };

        // X509TrustManager: make checkServerTrusted a no-op
        const X509TrustManager = Java.registerClass({
            name: "com.example.TrustAllX509",
            implements: [Java.use("javax.net.ssl.X509TrustManager")],
            methods: {
                checkClientTrusted: function () {},
                checkServerTrusted: function () {},
                getAcceptedIssuers: function () { return []; }
            }
        });

        // SSLContext.init -> inject our trust-all manager
        SSLContext.init.implementation = function (km, tm, sr) {
            console.log("[+] SSLContext.init hijacked");
            this.init(km, [X509TrustManager.$new()], sr);
        };

        // OkHttp CertificatePinner
        try {
            const CertPinner = Java.use("okhttp3.CertificatePinner");
            CertPinner.check.overload("java.lang.String", "java.util.List")
                .implementation = function () {
                console.log("[+] okhttp CertificatePinner.check bypassed");
            };
        } catch (e) { /* no okhttp */ }

        // WebView / HttpUrlConnection path
        try {
            const HttpClientBuilder = Java.use("org.apache.http.impl.client.HttpClientBuilder");
            HttpClientBuilder.build.implementation = function () {
                console.log("[+] HttpClientBuilder.build bypassed");
                return this.build();
            };
        } catch (e) { /* no apache http */ }
    });
}

function bypassNativePinning() {
    console.log("[*] Bypassing native-layer pinning (OpenSSL)...");
    // Many apps verify certs in native code using OpenSSL.
    // Hook SSL_CTX_set_cert_verify_callback / SSL_set_verify.
    const sslVerify = Module.findExportByName("libssl.so", "SSL_get_verify_result");
    if (sslVerify !== null) {
        Interceptor.replace(sslVerify, new NativeCallback(function () {
            console.log("[+] SSL_get_verify_result -> 0 (X509_V_OK)");
            return 0;
        }, "int", ["pointer"]));
    }
    const verifyCb = Module.findExportByName("libssl.so", "SSL_CTX_set_verify");
    if (verifyCb !== null) {
        Interceptor.attach(verifyCb, {
            onEnter(args) {
                console.log("[+] SSL_CTX_set_verify forced to SSL_VERIFY_NONE");
                args[1] = ptr(0);  // SSL_VERIFY_NONE
            }
        });
    }
}

bypassJavaPinning();
bypassNativePinning();
console.log("[*] Pinning bypass scripts loaded.");
