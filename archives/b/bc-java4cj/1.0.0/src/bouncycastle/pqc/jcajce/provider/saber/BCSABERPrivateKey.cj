// BCSABERPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.saber.BCSABERPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::saber

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::saber::SABERParameters
use bouncycastle::pqc::crypto::saber::SABERPrivateKeyParameters
use bouncycastle::pqc::crypto::saber::SABERPublicKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::SABERKey
use bouncycastle::pqc::jcajce::spec::SABERParameterSpec
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCSABERPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (SABERPrivateKeyParameters) PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCSABERPrivateKey)        {
            BCSABERPrivateKey otherKey = (BCSABERPrivateKey)o;

            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getPublicKey(): BCSABERPublicKey {
    let p: SABERParameters = params.getParameters()
    let sk: Array<Int8> = params.getPrivateKey()
    let pkOff: Int64 = saberIndcpaSecretKeyBytes(p)
    let pkSize: Int64 = saberPublicKeyBytes(p)
    let pk: Array<Int8> = Arrays.copyOfRange(sk, pkOff, pkOff + pkSize)
    return new BCSABERPublicKey(new SABERPublicKeyParameters(p, pk))
    }

    static public func saberIndcpaSecretKeyBytes(p: SABERParameters): Int64 {
    let eq: Int64 = (if(p.name.startsWith("u")) { 12 } else { 13 })
    return p.getL() * eq * 32
    }

    static public func saberPublicKeyBytes(p: SABERParameters): Int64 {
    return p.getL() * 320 + 32
    }

    public func getAlgorithm(): String {
    return "SABER"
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

    public func getParameterSpec(): SABERParameterSpec {
    return SABERParameterSpec.fromName(params.getParameters().getName())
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