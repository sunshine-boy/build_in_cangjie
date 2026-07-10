// BCDilithiumPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.dilithium.BCDilithiumPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::dilithium

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPrivateKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::jcajce::interfaces::DilithiumPrivateKey
use bouncycastle::pqc::jcajce::interfaces::DilithiumPublicKey
use bouncycastle::pqc::jcajce::provider::util::KeyUtil
use bouncycastle::pqc::jcajce::spec::DilithiumParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

interface BCDilithiumPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    init((DilithiumPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo), keyInfo.getAttributes())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCDilithiumPrivateKey)        {
            BCDilithiumPrivateKey otherKey = (BCDilithiumPrivateKey)o;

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

    public func getPublicKey(): DilithiumPublicKey {
    return new BCDilithiumPublicKey(params.getPublicKeyParameters())
    }

    public func getParameterSpec(): DilithiumParameterSpec {
    return DilithiumParameterSpec.fromName(params.getParameters().getName())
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