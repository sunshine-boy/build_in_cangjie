// BCMLDSAPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::mldsa

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::crypto::util::PrivateKeyFactory
use bouncycastle::jcajce::interfaces::BCKey
use bouncycastle::jcajce::interfaces::MLDSAPrivateKey
use bouncycastle::jcajce::interfaces::MLDSAPublicKey
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::spec::MLDSAParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Fingerprint
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::io

interface BCMLDSAPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.encoding = keyInfo.getEncoded()
    init((MLDSAPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo), keyInfo.getAttributes())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCMLDSAPrivateKey)        {
            BCMLDSAPrivateKey otherKey = (BCMLDSAPrivateKey)o;

            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    let publicKey: MLDSAPublicKey = getPublicKey()
    if (publicKey != null)        {
            return publicKey.hashCode() {
    }
    return getParameterSpec().hashCode()
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getPrivateKey(preferSeedOnly: Bool): MLDSAPrivateKey {
    if (preferSeedOnly)        {
            byte[] seed = params.getSeed();
            if (seed != null)
            {
                return new BCMLDSAPrivateKey(this.params.getParametersWithFormat(MLDSAPrivateKeyParameters.SEED_ONLY)) {
        ;
            }
    }
    return new BCMLDSAPrivateKey(this.params.getParametersWithFormat(MLDSAPrivateKeyParameters.EXPANDED_KEY))
    }

    public func getEncoded(): Array<Int8> {
    if (encoding == null)        {
            encoding = KeyUtil.getEncodedPrivateKeyInfo(params, attributes) {
    }
    return Arrays.clone(encoding)
    }

    public func getPublicKey(): MLDSAPublicKey {
    let publicKeyParameters: MLDSAPublicKeyParameters = params.getPublicKeyParameters()
    if (publicKeyParameters == null) {
        return null
    }
    return BCMLDSAPublicKey(publicKeyParameters)
    }

    public func getPrivateData(): Array<Int8> {
    return params.getEncoded()
    }

    public func getSeed(): Array<Int8> {
    return params.getSeed()
    }

    public func getParameterSpec(): MLDSAParameterSpec {
    return MLDSAParameterSpec.fromName(params.getParameters().getName())
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    let keyBytes: Array<Int8> = params.getPublicKey()
    // -DM Hex.toHexString
    HexString        buf.append(getAlgorithm())            .append(" ")            .append("Private Key").append(" [")            .append(new Fingerprint(keyBytes).toString())            .append("]")            .append(nl)            .append("    public data: ")            .append(Hex.toHexString(keyBytes))            .append(nl)
    return buf.toString()
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    init(PrivateKeyInfo.getInstance(enc))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}