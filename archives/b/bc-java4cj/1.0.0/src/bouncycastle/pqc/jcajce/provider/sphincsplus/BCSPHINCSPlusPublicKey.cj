// BCSPHINCSPlusPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sphincsplus.BCSPHINCSPlusPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::sphincsplus

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::SPHINCSPlusPublicKey
use bouncycastle::pqc::jcajce::spec::SPHINCSPlusParameterSpec
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusPublicKeyParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

interface BCSPHINCSPlusPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.params = (SPHINCSPlusPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCSPHINCSPlusPublicKey)        {
            BCSPHINCSPlusPublicKey otherKey = (BCSPHINCSPlusPublicKey)o;

            return Arrays.areEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(params.getEncoded())
    }

    public func getAlgorithm(): String {
    return "SPHINCS+" + "-" + Strings.toUpperCase(params.getParameters().getName())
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

    public func getParameterSpec(): SPHINCSPlusParameterSpec {
    return SPHINCSPlusParameterSpec.fromName(params.getParameters().getName())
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