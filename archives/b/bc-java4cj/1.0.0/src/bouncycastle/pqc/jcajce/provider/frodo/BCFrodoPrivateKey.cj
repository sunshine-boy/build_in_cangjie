// BCFrodoPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.frodo.BCFrodoPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::frodo

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::frodo::FrodoPrivateKeyParameters
use bouncycastle::pqc::crypto::frodo::FrodoPublicKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::FrodoKey
use bouncycastle::pqc::jcajce::spec::FrodoParameterSpec
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCFrodoPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (FrodoPrivateKeyParameters) PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCFrodoPrivateKey)        {
            BCFrodoPrivateKey otherKey = (BCFrodoPrivateKey)o;

            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getPublicKey(): BCFrodoPublicKey {
    let sk: Array<Int8> = params.getPrivateKey()
    let sBytes: Int64 = params.getParameters().getSessionKeySize() / 8
    let n: Int64 = frodoN(params.getParameters())
    let pkSize: Int64 = sk.size - (sBytes << 1) - (n << 4)
    let pk: Array<Int8> = Arrays.copyOfRange(sk, sBytes, sBytes + pkSize)
    return new BCFrodoPublicKey(new FrodoPublicKeyParameters(params.getParameters(), pk))
    }

    static public func frodoN(params: org.bouncycastle.pqc.crypto.frodo.FrodoParameters): Int64 {
    let name: String = params.name
    if (name.indexOf("640") >= 0) {
        return 640
    }
    if (name.indexOf("976") >= 0) {
        return 976
    }
    if (name.indexOf("1344") >= 0) {
        return 1344
    }
    throw Error("unknown Frodo parameter set: " + name)
    }

    public func getAlgorithm(): String {
    return "Frodo"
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

    public func getParameterSpec(): FrodoParameterSpec {
    return FrodoParameterSpec.fromName(params.getParameters().getName())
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