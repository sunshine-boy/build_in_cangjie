// BCSDitHPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sdith.BCSDitHPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::sdith

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::crypto::sdith::SDitHPublicKeyParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::SDitHKey
use bouncycastle::pqc::jcajce::spec::SDitHParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io
use std::security

interface BCSDitHPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.params = (SDitHPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCSDitHPublicKey)        {
            BCSDitHPublicKey otherKey = (BCSDitHPublicKey)o;
            return Arrays.areEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(params.getEncoded())
    }

    public func getAlgorithm(): String {
    return Strings.toUpperCase(params.getParameters().getName())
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

    public func getParameterSpec(): SDitHParameterSpec {
    return SDitHParameterSpec.fromName(params.getParameters().getName())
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