// BCNTRULPRimePublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruprime.BCNTRULPRimePublicKey
// 模块: bouncycastle::pqc::jcajce::provider::ntruprime

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimePublicKeyParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::NTRULPRimeKey
use bouncycastle::pqc::jcajce::spec::NTRULPRimeParameterSpec
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCNTRULPRimePublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.params = (NTRULPRimePublicKeyParameters) PublicKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCNTRULPRimePublicKey)        {
            BCNTRULPRimePublicKey otherKey = (BCNTRULPRimePublicKey)o;

            return Arrays.areEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(params.getEncoded())
    }

    public func getAlgorithm(): String {
    return "NTRULPRime"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            SubjectPublicKeyInfo pki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(params);

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getParameterSpec(): NTRULPRimeParameterSpec {
    return NTRULPRimeParameterSpec.fromName(params.getParameters().getName())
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