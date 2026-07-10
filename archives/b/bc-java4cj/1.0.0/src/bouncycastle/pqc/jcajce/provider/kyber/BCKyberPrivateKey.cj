// BCKyberPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.kyber.BCKyberPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::kyber

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::util::PrivateKeyFactory
use bouncycastle::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::KyberPrivateKey
use bouncycastle::pqc::jcajce::interfaces::KyberPublicKey
use bouncycastle::pqc::jcajce::spec::KyberParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

interface BCKyberPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (MLKEMPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    this.algorithm = Strings.toUpperCase(params.getParameters().getName())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCKyberPrivateKey)        {
            BCKyberPrivateKey otherKey = (BCKyberPrivateKey)o;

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
    try        {
            PrivateKeyInfo pki = PrivateKeyInfoFactory.createPrivateKeyInfo(params, attributes);

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getPublicKey(): KyberPublicKey {
    return new BCKyberPublicKey(params.getPublicKeyParameters())
    }

    public func getParameterSpec(): KyberParameterSpec {
    return KyberParameterSpec.fromName(params.getParameters().getName())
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