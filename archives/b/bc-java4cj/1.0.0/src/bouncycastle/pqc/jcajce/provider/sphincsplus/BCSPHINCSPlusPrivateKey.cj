// BCSPHINCSPlusPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sphincsplus.BCSPHINCSPlusPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::sphincsplus

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::SPHINCSPlusPrivateKey
use bouncycastle::pqc::jcajce::interfaces::SPHINCSPlusPublicKey
use bouncycastle::pqc::jcajce::spec::SPHINCSPlusParameterSpec
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusPrivateKeyParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusPublicKeyParameters
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCSPHINCSPlusPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (SPHINCSPlusPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCSPHINCSPlusPrivateKey)        {
            BCSPHINCSPlusPrivateKey otherKey = (BCSPHINCSPlusPrivateKey)o;

            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getAlgorithm(): String {
    return "SPHINCS+"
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

    public func getPublicKey(): SPHINCSPlusPublicKey {
    return new BCSPHINCSPlusPublicKey(new SPHINCSPlusPublicKeyParameters(params.getParameters(), params.getPublicKey()))
    }

    public func getParameterSpec(): SPHINCSPlusParameterSpec {
    return SPHINCSPlusParameterSpec.fromName(params.getParameters().getName())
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