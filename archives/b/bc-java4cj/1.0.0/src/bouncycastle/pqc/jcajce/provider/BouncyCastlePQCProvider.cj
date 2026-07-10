// BouncyCastlePQCProvider.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use std::collection
use std::io
use std::security

class BouncyCastlePQCProvider {

    public func run(): Any {
    setup()
    return null
    }

    public func setup() {
    loadAlgorithms(ALGORITHM_PACKAGE, ALGORITHMS)
    }

    public func loadAlgorithms(packageName: String, names: Array<String>) {
    var i = 0
    while (i != names.size) {
        let clazz: Type = loadClass(BouncyCastlePQCProvider.class, packageName + names[i] + "$Mappings")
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

    public func setParameter(parameterName: String, parameter: Any) {
    synchronized (CONFIGURATION)        {
            //((BouncyCastleProviderConfiguration)CONFIGURATION).setParameter(parameterName, parameter);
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
    synchronized (keyInfoConverters)        {
            return (AsymmetricKeyInfoConverter)keyInfoConverters[oid];
        }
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