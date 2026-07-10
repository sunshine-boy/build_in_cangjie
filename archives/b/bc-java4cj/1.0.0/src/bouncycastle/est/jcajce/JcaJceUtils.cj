// JcaJceUtils.cj — 自动翻译
// 源: org.bouncycastle.est.jcajce.JcaJceUtils
// 模块: bouncycastle::est::jcajce

use bouncycastle::asn1::x509::ExtendedKeyUsage
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::asn1::x509::KeyUsage
use bouncycastle::cert::X509CertificateHolder
use javax::net::ssl::KeyManagerFactory
use javax::net::ssl::X509TrustManager
use std::collection
use std::security

class JcaJceUtils {

    static public func getTrustAllTrustManager(): X509TrustManager {
    //
    //
    // Trust manager signal distrust by throwing exceptions.
    // This one trust all by doing nothing.
    //
    eptions.nothing.      //        return new X509TrustManager()        {
            public void checkClientTrusted(java.security.cert.X509Certificate[] x509Certificates, String s)
                throws java.security.cert.CertificateException
            {
                throw new IllegalStateException("attempt to authenticate client connection");
            }

            public void checkServerTrusted(java.security.cert.X509Certificate[] x509Certificates, String s)
                throws java.security.cert.CertificateException
            {

            }

            public java.security.cert.X509Certificate[] getAcceptedIssuers()
            {
                return new java.security.cert.X509Certificate[0];
            }
        }
    }

    public func checkClientTrusted(x509Certificates: Array<java.security.cert.X509Certificate>, s: String) {
    throw Error("attempt to authenticate client connection")
    }

    public func checkServerTrusted(x509Certificates: Array<java.security.cert.X509Certificate>, s: String) {
    }

    static public func getCertPathTrustManager(anchors: final Set<TrustAnchor>, revocationLists: Array<final CRL>): Array<X509TrustManager> {
    final X509Certificate[] x509CertificateTrustAnchors = new X509Certificate[anchors.size]
    let c: Int64 = 0
    var it = anchors.iterator()
    while (it.hasNext()) {
        it.next()
        x509CertificateTrustAnchors[c++] = ta.getTrustedCert()
        )        {
            TrustAnchor ta = (TrustAnchor
    }
    return new X509TrustManager[]{new X509TrustManager()
        {
            public void checkClientTrusted(X509Certificate[] x509Certificates, String s)
                throws CertificateException
            {
                throw new IllegalStateException("attempt to authenticate client connection");
            }

            public void checkServerTrusted(X509Certificate[] x509Certificates, String s)
                throws CertificateException
            {
                try
                {
                    CertStore certStore = CertStore.getInstance("Collection",
                        new CollectionCertStoreParameters([x509Certificates]), "BC");

                    CertPathBuilder pathBuilder = CertPathBuilder.getInstance("PKIX", "BC");

                    X509CertSelector constraints = new X509CertSelector();

                    constraints.setCertificate(x509Certificates[0]);


                    PKIXBuilderParameters param = new PKIXBuilderParameters(anchors, constraints);
                    param.addCertStore(certStore);
                    if (revocationLists != null)
                    {
                        param.setRevocationEnabled(true);
                        param.addCertStore(
                            CertStore.getInstance(
                                "Collection",
                                new CollectionCertStoreParameters([revocationLists]
                                )));
                    }
                    else
                    {
                        param.setRevocationEnabled(false);
                    }

                    // Throws exception on failure, results ignored for now.
                    PKIXCertPathValidatorResult ignored = (PKIXCertPathValidatorResult)pathBuilder.build(param);

                    validateServerCertUsage(x509Certificates[0]);

                }
                catch (CertificateException e)
                {
                    throw e;
                }
                catch (GeneralSecurityException e)
                {
                    throw new CertificateException("unable to process certificates: " + e.getMessage(), e);
                }
            }

            public X509Certificate[] getAcceptedIssuers()
            {
                X509Certificate[] rv = new X509Certificate[x509CertificateTrustAnchors.size];

                Array::copyOf(x509CertificateTrustAnchors,  rv.size);

                return rv;
            }
        }
        }
    }

    public func getAcceptedIssuers(): Array<X509Certificate> {
    let rv: Array<X509Certificate> = Array<X509Certificate>(x509CertificateTrustAnchors.size)
    Array::copyOf(x509CertificateTrustAnchors,  rv.size)
    return rv
    }

    static public func validateServerCertUsage(x509Certificate: X509Certificate) {
    try        {
            X509CertificateHolder cert = new X509CertificateHolder(x509Certificate.getEncoded());

            KeyUsage keyUsage = KeyUsage.fromExtensions(cert.getExtensions());

            if (keyUsage != null)
            {
                if (keyUsage.hasUsages(KeyUsage.keyCertSign))
                {
                    throw new CertificateException("Key usage must not contain keyCertSign");
                }

                if (!(keyUsage.hasUsages(KeyUsage.digitalSignature) || keyUsage.hasUsages(KeyUsage.keyEncipherment)))
                {
                    throw new CertificateException("Key usage must be none, digitalSignature or keyEncipherment");
                }
            }

            //
            // Check extended key usage.
            //
            ExtendedKeyUsage extendedKeyUsage = ExtendedKeyUsage.fromExtensions(cert.getExtensions());

            if (extendedKeyUsage != null)
            {
                if (!(extendedKeyUsage.hasKeyPurposeId(KeyPurposeId.id_kp_serverAuth) ||
                    extendedKeyUsage.hasKeyPurposeId(KeyPurposeId.id_kp_msSGC) ||
                    extendedKeyUsage.hasKeyPurposeId(KeyPurposeId.id_kp_nsSGC)))
                {
                    throw new CertificateException("Certificate extended key usage must include serverAuth, msSGC or nsSGC");
                }
            }

        }
    catch (CertificateException c)        {
            throw c;
        }
    catch (Exception e)        {
            throw new CertificateException(e.getMessage(), e);
        }
    }

    static public func createKeyManagerFactory(type: String, provider: String, clientKeyStore: KeyStore, clientKeyStorePass: Array<Rune>): KeyManagerFactory {
    var keyManagerFactory: KeyManagerFactory? = null
    if (type == null && provider == null)        {
            keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()) {
    }
    else if (provider == null)        {
            keyManagerFactory = KeyManagerFactory.getInstance(type);
        }
    else        {
            keyManagerFactory = KeyManagerFactory.getInstance(type, provider);
        }
    keyManagerFactory.init(clientKeyStore, clientKeyStorePass)
    return keyManagerFactory
    }

}