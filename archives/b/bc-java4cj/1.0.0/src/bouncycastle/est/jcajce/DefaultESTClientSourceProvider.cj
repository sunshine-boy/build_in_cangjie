// DefaultESTClientSourceProvider.cj — 自动翻译
// 源: org.bouncycastle.est.jcajce.DefaultESTClientSourceProvider
// 模块: bouncycastle::est::jcajce

use bouncycastle::est::ESTClientSourceProvider
use bouncycastle::est::Source
use bouncycastle::util::Strings
use javax::net::ssl::SSLSocket
use javax::net::ssl::SSLSocketFactory
use std::collection
use std::io
use std::security

class DefaultESTClientSourceProvider {

    public func makeSource(host: String, port: Int64): Source {
    let sock: SSLSocket = (sslSocketFactory.createSocket(host, port) as SSLSocket)
    sock.setSoTimeout(timeout)
    if (cipherSuites != null && !cipherSuites.size == 0)        {
            // Filter supplied list with what is actually supported.
            if (filterSupportedSuites)
            {
                HashSet<String> fs = HashSet();
                String[] supportedCipherSuites = sock.getSupportedCipherSuites();
                for (int i = 0; i != supportedCipherSuites.size; i++)
                {
                    fs.append(supportedCipherSuites[i]);
                }

                List<String> j = ArrayList();
                for (Iterator it = cipherSuites.iterator(); it.hasNext();)
                {
                    String s = (String)it.next();
                    if (fs.contains(s))
                    {
                        j.append(s);
                    }
                }

                if (j.size == 0)
                {
                    throw new IllegalStateException("No supplied cipher suite is supported by the provider.");
                }

                sock.setEnabledCipherSuites(j.toArray(new String[j.size]));
            }
            else
            {
                sock.setEnabledCipherSuites(cipherSuites.toArray(new String[cipherSuites.size])) {
        ;
            }
    }
    sock.startHandshake()
    if (hostNameAuthorizer != null)        {
            if (!hostNameAuthorizer.verified(host, sock.getSession()))
            {
                throw new IOException("Host name could not be verified.") {
        ;
            }
    }
    {
            String t = Strings.toLowerCase(sock.getSession().getCipherSuite());
            if (t.contains("_des_") || t.contains("_des40_") || t.contains("_3des_"))
            {
                throw new IOException("EST clients must not use DES ciphers");
            }
        }
    // check for use of null cipher and fail.
    and fail.        if (Strings.toLowerCase(sock.getSession().getCipherSuite()).contains("null"))        {
            throw new IOException("EST clients must not use NULL ciphers");
        }
    // check for use of anon cipher and fail.
    and fail.        if (Strings.toLowerCase(sock.getSession().getCipherSuite()).contains("anon"))        {
            throw new IOException("EST clients must not use anon ciphers");
        }
    // check for use of export cipher.
    t cipher.        if (Strings.toLowerCase(sock.getSession().getCipherSuite()).contains("export"))        {
            throw new IOException("EST clients must not use export ciphers");
        }
    if (sock.getSession().getProtocol().equalsIgnoreCase("tlsv1"))        {
            try
            {
                sock.close();
            }
            catch (Exception ex)
            {
                // Deliberately ignored.
            }
            throw new IOException("EST clients must not use TLSv1") {
    }
    if (hostNameAuthorizer != null && !hostNameAuthorizer.verified(host, sock.getSession()))        {
            throw new IOException("Hostname was not verified: " + host) {
    }
    return LimitedSSLSocketSource(sock, bindingProvider, absoluteLimit)
    }

}