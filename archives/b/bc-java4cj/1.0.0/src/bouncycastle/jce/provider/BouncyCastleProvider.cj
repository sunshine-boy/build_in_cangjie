// BouncyCastleProvider.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.BouncyCastleProvider
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jcajce::provider::symmetric::util::ClassUtil
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::jcajce::provider::newhope::NHKeyFactorySpi
use bouncycastle::pqc::jcajce::provider::sphincs::Sphincs256KeyFactorySpi
use std::collection
use std::io
use std::security

class BouncyCastleProvider {

    public func run(): Any {
    setup()
    return null
    }

    public func setup() {
    loadAlgorithms(DIGEST_PACKAGE, DIGESTS)
    loadAlgorithms(SYMMETRIC_PACKAGE, SYMMETRIC_GENERIC)
    loadAlgorithms(SYMMETRIC_PACKAGE, SYMMETRIC_MACS)
    loadAlgorithms(SYMMETRIC_PACKAGE, SYMMETRIC_CIPHERS)
    loadAlgorithms(ASYMMETRIC_PACKAGE, ASYMMETRIC_GENERIC)
    loadAlgorithms(ASYMMETRIC_PACKAGE, ASYMMETRIC_CIPHERS)
    loadAlgorithms(KEYSTORE_PACKAGE, KEYSTORES)
    loadAlgorithms(SECURE_RANDOM_PACKAGE, SECURE_RANDOMS)
    loadAlgorithms(KDF_PACKAGE, KDFS)
    loadPQCKeys()
    // so we can handle certificates containing them.
    //
    //
    // X509Store
    //
    509Store      //        put("X509Store.CERTIFICATE/COLLECTION", "org.bouncycastle.jce.provider.X509StoreCertCollection")
    put("X509Store.ATTRIBUTECERTIFICATE/COLLECTION", "org.bouncycastle.jce.provider.X509StoreAttrCertCollection")
    put("X509Store.CRL/COLLECTION", "org.bouncycastle.jce.provider.X509StoreCRLCollection")
    put("X509Store.CERTIFICATEPAIR/COLLECTION", "org.bouncycastle.jce.provider.X509StoreCertPairCollection")
    put("X509Store.CERTIFICATE/LDAP", "org.bouncycastle.jce.provider.X509StoreLDAPCerts")
    put("X509Store.CRL/LDAP", "org.bouncycastle.jce.provider.X509StoreLDAPCRLs")
    put("X509Store.ATTRIBUTECERTIFICATE/LDAP", "org.bouncycastle.jce.provider.X509StoreLDAPAttrCerts")
    put("X509Store.CERTIFICATEPAIR/LDAP", "org.bouncycastle.jce.provider.X509StoreLDAPCertPairs")
    //
    //
    //
    // X509StreamParser
    //
    amParser      //        put("X509StreamParser.CERTIFICATE", "org.bouncycastle.jce.provider.X509CertParser")
    put("X509StreamParser.ATTRIBUTECERTIFICATE", "org.bouncycastle.jce.provider.X509AttrCertParser")
    put("X509StreamParser.CRL", "org.bouncycastle.jce.provider.X509CRLParser")
    put("X509StreamParser.CERTIFICATEPAIR", "org.bouncycastle.jce.provider.X509CertPairParser")
    //
    //
    // cipher engines
    //
    engines      //        put("Cipher.BROKENPBEWITHMD5ANDDES", "org.bouncycastle.jce.provider.BrokenJCEBlockCipher$BrokePBEWithMD5AndDES")
    put("Cipher.BROKENPBEWITHSHA1ANDDES", "org.bouncycastle.jce.provider.BrokenJCEBlockCipher$BrokePBEWithSHA1AndDES")
    put("Cipher.OLDPBEWITHSHAANDTWOFISH-CBC", "org.bouncycastle.jce.provider.BrokenJCEBlockCipher$OldPBEWithSHAAndTwofish")
    // Certification Path API
    Path API        put("CertPathValidator.RFC3281", "org.bouncycastle.jce.provider.PKIXAttrCertPathValidatorSpi")
    put("CertPathBuilder.RFC3281", "org.bouncycastle.jce.provider.PKIXAttrCertPathBuilderSpi")
    put("CertPathValidator.RFC3280", "org.bouncycastle.jce.provider.PKIXCertPathValidatorSpi")
    put("CertPathBuilder.RFC3280", "org.bouncycastle.jce.provider.PKIXCertPathBuilderSpi")
    put("CertPathValidator.PKIX", "org.bouncycastle.jce.provider.PKIXCertPathValidatorSpi")
    put("CertPathBuilder.PKIX", "org.bouncycastle.jce.provider.PKIXCertPathBuilderSpi")
    put("CertStore.Collection", "org.bouncycastle.jce.provider.CertStoreCollectionSpi")
    put("CertStore.LDAP", "org.bouncycastle.jce.provider.X509LDAPCertStoreSpi")
    put("CertStore.Multi", "org.bouncycastle.jce.provider.MultiCertStoreSpi")
    put("Alg.Alias.CertStore.X509LDAP", "LDAP")
    }

    public func loadAlgorithms(packageName: String, names: Array<String>) {
    var i = 0
    while (i != names.size) {
        let clazz: Type = ClassUtil.loadClass(BouncyCastleProvider.class, packageName + names[i] + "$Mappings")
        if (clazz != null)            {
                try
                {
                    ((AlgorithmProvider)clazz.newInstance()).configure(this);
                }
                catch (Exception e)
                {   // this should never ever happen!!
                    throw new InternalError("cannot create instance of "
                        + packageName + names[i] + "$Mappings : " + e) {
            ;
                }
        }
        i++
    }
    }

    public func loadPQCKeys() {
    addKeyInfoConverter(PQCObjectIdentifiers.sphincs256, new Sphincs256KeyFactorySpi())
    addKeyInfoConverter(PQCObjectIdentifiers.newHope, new NHKeyFactorySpi())
    }

    public func setParameter(parameterName: String, parameter: Any) {
    synchronized (CONFIGURATION)        {
            ((BouncyCastleProviderConfiguration)CONFIGURATION).setParameter(parameterName, parameter);
        }
    }

    public func hasAlgorithm(type: String, name: String): Bool {
    return containsKey(type + "." + name) || containsKey("Alg.Alias." + type + "." + name)
    }

    public func addAlgorithm(key: String, value: String) {
    if (containsKey(key))        {
            throw new IllegalStateException("duplicate provider key (" + key + ") found") {
    }
    put(key, value)
    }

    public func addKeyInfoConverter(oid: ASN1ObjectIdentifier, keyInfoConverter: AsymmetricKeyInfoConverter) {
    synchronized (keyInfoConverters)        {
            keyInfoConverters.put(oid, keyInfoConverter);
        }
    }

    public func getKeyInfoConverter(oid: ASN1ObjectIdentifier): AsymmetricKeyInfoConverter {
    return (keyInfoConverters[oid] as AsymmetricKeyInfoConverter)
    }

    public func addAttributes(key: String, attributeMap: String>) {
    var it = attributeMap.keys.iterator()
    while (it.hasNext()) {
        it.next()
        let attributeKey: String = key + " " + attributeName
        if (containsKey(attributeKey))            {
                throw new IllegalStateException("duplicate provider attribute key (" + attributeKey + ") found") {
        }
        put(attributeKey, attributeMap[attributeName])
        )        {
            String attributeName = (String
    }
    }

    static public func getAsymmetricKeyInfoConverter(algorithm: ASN1ObjectIdentifier): AsymmetricKeyInfoConverter {
    synchronized (keyInfoConverters)        {
            return (AsymmetricKeyInfoConverter)keyInfoConverters[algorithm];
        }
    }

    static public func getPublicKey(publicKeyInfo: SubjectPublicKeyInfo): PublicKey {
    let converter: AsymmetricKeyInfoConverter = getAsymmetricKeyInfoConverter(publicKeyInfo.getAlgorithm().getAlgorithm())
    if (converter == null) {
        return null
    }
    return converter.generatePublic(publicKeyInfo)
    }

    static public func getPrivateKey(privateKeyInfo: PrivateKeyInfo): PrivateKey {
    let converter: AsymmetricKeyInfoConverter = getAsymmetricKeyInfoConverter(privateKeyInfo.getPrivateKeyAlgorithm().getAlgorithm())
    if (converter == null) {
        return null
    }
    return converter.generatePrivate(privateKeyInfo)
    }

}