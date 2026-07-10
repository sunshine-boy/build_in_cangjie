// BCDilithiumPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.dilithium.BCDilithiumPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::dilithium

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPublicKeyParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::jcajce::interfaces::DilithiumPublicKey
use bouncycastle::pqc::jcajce::provider::util::KeyUtil
use bouncycastle::pqc::jcajce::spec::DilithiumParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

interface BCDilithiumPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    init((DilithiumPublicKeyParameters) PublicKeyFactory.createKey(keyInfo))
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCDilithiumPublicKey)        {
            BCDilithiumPublicKey otherKey = (BCDilithiumPublicKey)o;

            return Arrays.areEqual(getEncoded(), otherKey.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(getEncoded())
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getEncoded(): Array<Int8> {
    if (encoding == null)        {
            encoding = KeyUtil.getEncodedSubjectPublicKeyInfo(params) {
    }
    return Arrays.clone(encoding)
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getParameterSpec(): DilithiumParameterSpec {
    return DilithiumParameterSpec.fromName(params.getParameters().getName())
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    init(SubjectPublicKeyInfo.getInstance(enc))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}