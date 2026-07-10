// BCMLKEMPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mlkem.BCMLKEMPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::mlkem

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::util::PrivateKeyFactory
use bouncycastle::crypto::util::PrivateKeyInfoFactory
use bouncycastle::jcajce::interfaces::BCKey
use bouncycastle::jcajce::interfaces::MLKEMPrivateKey
use bouncycastle::jcajce::interfaces::MLKEMPublicKey
use bouncycastle::jcajce::spec::MLKEMParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Fingerprint
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::io

interface BCMLKEMPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.priorEncoding = keyInfo.getEncoded()
    this.params = (MLKEMPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    this.algorithm = Strings.toUpperCase(MLKEMParameterSpec.fromName(params.getParameters().getName()).getName())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCMLKEMPrivateKey)        {
            BCMLKEMPrivateKey otherKey = (BCMLKEMPrivateKey)o;

            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getEncoded(): Array<Int8> {
    try        {
            if (priorEncoding != null)
            {
                return priorEncoding;
            }
            PrivateKeyInfo pki = PrivateKeyInfoFactory.createPrivateKeyInfo(params, attributes);

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getPublicKey(): MLKEMPublicKey {
    return new BCMLKEMPublicKey(params.getPublicKeyParameters())
    }

    public func getPrivateData(): Array<Int8> {
    return params.getEncoded()
    }

    public func getSeed(): Array<Int8> {
    return params.getSeed()
    }

    public func getPrivateKey(preferSeedOnly: Bool): MLKEMPrivateKey {
    if (preferSeedOnly)        {
            byte[] seed = params.getSeed();
            if (seed != null)
            {
                return new BCMLKEMPrivateKey(this.params.withPreferredFormat(MLDSAPrivateKeyParameters.SEED_ONLY)) {
        ;
            }
    }
    return new BCMLKEMPrivateKey(this.params.withPreferredFormat(MLDSAPrivateKeyParameters.EXPANDED_KEY))
    }

    public func getParameterSpec(): MLKEMParameterSpec {
    return MLKEMParameterSpec.fromName(params.getParameters().getName())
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