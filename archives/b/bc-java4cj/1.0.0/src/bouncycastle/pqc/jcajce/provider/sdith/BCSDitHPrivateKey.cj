// BCSDitHPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sdith.BCSDitHPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::sdith

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::sdith::SDitHPrivateKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::SDitHKey
use bouncycastle::pqc::jcajce::spec::SDitHParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io
use std::security

interface BCSDitHPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (SDitHPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCSDitHPrivateKey)        {
            BCSDitHPrivateKey otherKey = (BCSDitHPrivateKey)o;
            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getPublicKey(): BCSDitHPublicKey {
    return new BCSDitHPublicKey(params.getPublicKeyParameters())
    }

    public func getAlgorithm(): String {
    return Strings.toUpperCase(params.getParameters().getName())
    }

    public func getEncoded(): Array<Int8> {
    try        {
            PrivateKeyInfo pki = PrivateKeyInfoFactory.createPrivateKeyInfo(params, attributes);
            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getParameterSpec(): SDitHParameterSpec {
    return SDitHParameterSpec.fromName(params.getParameters().getName())
    }

    public func getFormat(): String {
    return "PKCS#8"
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