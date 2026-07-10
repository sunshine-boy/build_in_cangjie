// BCFalconPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.falcon.BCFalconPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::falcon

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::crypto::falcon::FalconPublicKeyParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::jcajce::interfaces::FalconPublicKey
use bouncycastle::pqc::jcajce::provider::util::KeyUtil
use bouncycastle::pqc::jcajce::spec::FalconParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

interface BCFalconPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    init((FalconPublicKeyParameters)PublicKeyFactory.createKey(keyInfo))
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCFalconPublicKey)        {
            BCFalconPublicKey otherKey = (BCFalconPublicKey)o;

            return Arrays.areEqual(this.getEncoded(), otherKey.getEncoded()) {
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

    public func getParameterSpec(): FalconParameterSpec {
    return FalconParameterSpec.fromName(params.getParameters().getName())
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