// BCFalconPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.falcon.BCFalconPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::falcon

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::falcon::FalconPrivateKeyParameters
use bouncycastle::pqc::crypto::falcon::FalconPublicKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::jcajce::interfaces::FalconPrivateKey
use bouncycastle::pqc::jcajce::interfaces::FalconPublicKey
use bouncycastle::pqc::jcajce::provider::util::KeyUtil
use bouncycastle::pqc::jcajce::spec::FalconParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

interface BCFalconPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    init((FalconPrivateKeyParameters) PrivateKeyFactory.createKey(keyInfo), keyInfo.getAttributes())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCFalconPrivateKey)        {
            BCFalconPrivateKey otherKey = (BCFalconPrivateKey)o;

            return Arrays.constantTimeAreEqual(getEncoded(), otherKey.getEncoded()) {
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
    if (encoding == null)        {
            encoding = KeyUtil.getEncodedPrivateKeyInfo(params, attributes) {
    }
    return Arrays.clone(encoding)
    }

    public func getParameterSpec(): FalconParameterSpec {
    return FalconParameterSpec.fromName(params.getParameters().getName())
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getPublicKey(): FalconPublicKey {
    return new BCFalconPublicKey(new FalconPublicKeyParameters(params.getParameters(), params.getPublicKey()))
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