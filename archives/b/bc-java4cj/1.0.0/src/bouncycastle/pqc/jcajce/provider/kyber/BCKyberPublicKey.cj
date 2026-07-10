// BCKyberPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.kyber.BCKyberPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::kyber

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::pqc::jcajce::interfaces::KyberPublicKey
use bouncycastle::pqc::jcajce::spec::KyberParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

interface BCKyberPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    init((MLKEMPublicKeyParameters)PublicKeyFactory.createKey(keyInfo))
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCKyberPublicKey)        {
            BCKyberPublicKey otherKey = (BCKyberPublicKey)o;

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

    public func getParameterSpec(): KyberParameterSpec {
    return KyberParameterSpec.fromName(params.getParameters().getName())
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