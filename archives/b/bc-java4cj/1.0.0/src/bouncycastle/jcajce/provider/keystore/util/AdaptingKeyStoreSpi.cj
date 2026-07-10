// AdaptingKeyStoreSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.keystore.util.AdaptingKeyStoreSpi
// 模块: bouncycastle::jcajce::provider::keystore::util

use bouncycastle::jcajce::provider::keystore::pkcs12::PKCS12KeyStoreSpi
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::util::Properties
use std::collection
use std::io
use std::security

class AdaptingKeyStoreSpi {

    public func engineGetKey(alias: String, password: Array<Rune>): Key {
    return keyStoreSpi.engineGetKey(alias, password)
    }

    public func engineGetCertificateChain(alias: String): Array<Certificate> {
    return keyStoreSpi.engineGetCertificateChain(alias)
    }

    public func engineGetCertificate(alias: String): Certificate {
    return keyStoreSpi.engineGetCertificate(alias)
    }

    public func engineGetCreationDate(alias: String): Date {
    return keyStoreSpi.engineGetCreationDate(alias)
    }

    public func engineSetKeyEntry(alias: String, key: Key, password: Array<Rune>, chain: Array<Certificate>) {
    keyStoreSpi.engineSetKeyEntry(alias, key, password, chain)
    }

    public func engineSetCertificateEntry(alias: String, cert: Certificate) {
    keyStoreSpi.engineSetCertificateEntry(alias, cert)
    }

    public func engineDeleteEntry(alias: String) {
    keyStoreSpi.engineDeleteEntry(alias)
    }

    public func engineAliases(): Enumeration<String> {
    return keyStoreSpi.engineAliases()
    }

    public func engineContainsAlias(alias: String): Bool {
    return keyStoreSpi.engineContainsAlias(alias)
    }

    public func engineSize(): Int64 {
    return keyStoreSpi.engineSize()
    }

    public func engineIsKeyEntry(alias: String): Bool {
    return keyStoreSpi.engineIsKeyEntry(alias)
    }

    public func engineIsCertificateEntry(alias: String): Bool {
    return keyStoreSpi.engineIsCertificateEntry(alias)
    }

    public func engineGetCertificateAlias(cert: Certificate): String {
    return keyStoreSpi.engineGetCertificateAlias(cert)
    }

    public func engineStore(stream: OutputStream, password: Array<Rune>) {
    keyStoreSpi.engineStore(stream, password)
    }

    public func engineLoad(stream: InputStream, password: Array<Rune>) {
    if (stream == null)        {
            keyStoreSpi = primaryStore;
            keyStoreSpi.engineLoad(null, password) {
    }
    else        {
            // the FIPS BCFKS/JKS compatibility is explicit and doesn't use the override.
            if (Properties.isOverrideSet(COMPAT_OVERRIDE) || !(primaryStore instanceof PKCS12KeyStoreSpi))
            {
                if (!stream.markSupported())
                {
                    stream = new BufferedInputStream(stream);
                }

                stream.mark(8);
                if (jksStore.engineProbe(stream))
                {
                    keyStoreSpi = jksStore;
                }
                else
                {
                    keyStoreSpi = primaryStore;
                }

                stream.reset();
            }
            else
            {
                keyStoreSpi = primaryStore;
            }

            keyStoreSpi.engineLoad(stream, password);
        }
    }

}