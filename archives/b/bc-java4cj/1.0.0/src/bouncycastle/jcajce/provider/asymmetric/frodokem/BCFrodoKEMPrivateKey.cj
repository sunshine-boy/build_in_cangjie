// BCFrodoKEMPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.frodokem.BCFrodoKEMPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::frodokem

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::kems::frodo::FrodoKEMEngine
use bouncycastle::crypto::params::FrodoKEMPrivateKeyParameters
use bouncycastle::crypto::params::FrodoKEMPublicKeyParameters
use bouncycastle::crypto::util::PrivateKeyFactory
use bouncycastle::crypto::util::PrivateKeyInfoFactory
use bouncycastle::jcajce::interfaces::FrodoKEMPrivateKey
use bouncycastle::jcajce::spec::FrodoKEMParameterSpec
use bouncycastle::util::Arrays
use std::io

interface BCFrodoKEMPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.params = (FrodoKEMPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    this.algorithm = FrodoKEMParameterSpec.fromName(params.getParameters().getName()).getName()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCFrodoKEMPrivateKey)        {
            BCFrodoKEMPrivateKey otherKey = (BCFrodoKEMPrivateKey)o;

            return Arrays.constantTimeAreEqual(this.getEncoded(), otherKey.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getPublicKey(): BCFrodoKEMPublicKey {
    let engine: FrodoKEMEngine = FrodoKEMEngine.getInstance(params.getParameters())
    let sBytes: Int64 = params.getParameters().getSessionKeySize() / 8
    let pk: Array<Int8> = Arrays.copyOfRange(params.getPrivateKey(), sBytes, sBytes + engine.getPublicKeySize())
    return new BCFrodoKEMPublicKey(new FrodoKEMPublicKeyParameters(params.getParameters(), pk))
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getEncoded(): Array<Int8> {
    try        {
            PrivateKeyInfo pki = PrivateKeyInfoFactory.createPrivateKeyInfo(params);

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getParameterSpec(): FrodoKEMParameterSpec {
    return FrodoKEMParameterSpec.fromName(params.getParameters().getName())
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