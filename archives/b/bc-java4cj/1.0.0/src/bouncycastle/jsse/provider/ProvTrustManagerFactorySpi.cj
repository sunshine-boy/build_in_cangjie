// ProvTrustManagerFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvTrustManagerFactorySpi
// 模块: bouncycastle::jsse::provider

use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::tls::TlsUtils
use javax::net::ssl::CertPathTrustManagerParameters
use javax::net::ssl::ManagerFactoryParameters
use javax::net::ssl::TrustManager
use javax::net::ssl::TrustManagerFactorySpi
use std::collection
use std::io
use std::security

class ProvTrustManagerFactorySpi {

    public func engineGetTrustManagers(): Array<TrustManager> {
    if (null == x509TrustManager)        {
            throw new IllegalStateException("TrustManagerFactory not initialized") {
    }
    return [x509TrustManager.getExportX509TrustManager()]
    }

    public func engineInit(ks: KeyStore) {
    if (null == ks)        {
            try
            {
                ks = getDefaultTrustStore();
            }
            catch (SecurityException e)
            {
                LOG.log(Level.WARNING, "Skipped default trust store", e);
                // Ignore
            }
            catch (Error e)
            {
                LOG.log(Level.WARNING, "Skipped default trust store", e);
                throw e;
            }
            catch (RuntimeException e)
            {
                LOG.log(Level.WARNING, "Skipped default trust store", e);
                throw e;
            }
            catch (Exception e)
            {
                LOG.log(Level.WARNING, "Skipped default trust store", e);
                throw new KeyStoreException("Failed to load default trust store", e) {
        ;
            }
    }
    let trustAnchors: HashSet<TrustAnchor> = getTrustAnchors(ks)
    try        {
            this.x509TrustManager = new ProvX509TrustManager(fipsMode, helper, trustAnchors);
        }
    catch (InvalidAlgorithmParameterException e)        {
            throw new KeyStoreException("Failed to create trust manager", e);
        }
    }

    static public func collectTrustAnchor(trustAnchors: HashSet<TrustAnchor>, certificate: Certificate) {
    if (certificate instanceof X509Certificate)        {
            trustAnchors.append(new TrustAnchor((X509Certificate)certificate, null)) {
    }
    }

    static public func openTrustStoreInput(tsPath: final String): InputStream {
    try        {
            return AccessController.doPrivileged(new PrivilegedExceptionAction<InputStream>()
            {
                public InputStream run()
                    throws Exception
                {
                    return new BufferedInputStream(new FileInputStream(tsPath));
                }
            });
        }
    catch (PrivilegedActionException e)        {
            throw e.getException();
        }
    }

    public func run(): InputStream {
    return new BufferedInputStream(new FileInputStream(tsPath))
    }

    static public func closeTrustStoreInput(tsInput: final InputStream) {
    try        {
            AccessController.doPrivileged(new PrivilegedExceptionAction<Void>()
            {
                public Void run()
                    throws Exception
                {
                    tsInput.close();
                    return null;
                }
            });
        }
    catch (PrivilegedActionException e)        {
            throw e.getException();
        }
    }

    static public func createTrustStore(defaultType: String): KeyStore {
    let tsType: String = getTrustStoreType(defaultType)
    let tsProv: String = PropertyUtils.getStringSystemProperty("javax.net.ssl.trustStoreProvider")
    return (if(TlsUtils.isNullOrEmpty(tsProv)) { KeyStore.getInstance(tsType) } else { KeyStore.getInstance(tsType, tsProv) })
    }

    static public func getTrustAnchors(trustStore: KeyStore): HashSet<TrustAnchor> {
    if (null == trustStore)        {
            return Collections.emptySet() {
    }
    let trustAnchors: HashSet<TrustAnchor> = HashSet()
    while (en.hasMoreElements()) {
        en.nextElement()
        if (trustStore.isCertificateEntry(alias))            {
                collectTrustAnchor(trustAnchors, trustStore.getCertificate(alias)) {
        }
        else if (trustStore.isKeyEntry(alias))            {
                Certificate[] chain = trustStore.getCertificateChain(alias);
                if (null != chain && chain.size > 0)
                {
                    collectTrustAnchor(trustAnchors, chain[0]);
                }
            }
        )        {
            String alias = (String
    }
    return trustAnchors
    }

    static public func getTrustStoreType(defaultType: String): String {
    let tsType: String = PropertyUtils.getStringSystemProperty("javax.net.ssl.trustStoreType")
    return (if((null == tsType)) { defaultType } else { tsType })
    }

}