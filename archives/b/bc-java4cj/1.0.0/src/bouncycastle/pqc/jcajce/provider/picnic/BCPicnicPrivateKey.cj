// BCPicnicPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.picnic.BCPicnicPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::picnic

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::PicnicKey
use bouncycastle::pqc::jcajce::spec::PicnicParameterSpec
use bouncycastle::pqc::legacy::picnic::PicnicPrivateKeyParameters
use bouncycastle::pqc::legacy::picnic::PicnicPublicKeyParameters
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCPicnicPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (PicnicPrivateKeyParameters) PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCPicnicPrivateKey)        {
            BCPicnicPrivateKey otherKey = (BCPicnicPrivateKey)o;

            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getPublicKey(): BCPicnicPublicKey {
    let sk: Array<Int8> = params.getEncoded()
    let stateSizeBytes: Int64 = (sk.size - 1) / 3
    let pubKeySize: Int64 = 1 + 2 * stateSizeBytes
    let pk: Array<Int8> = Array<Int8>(pubKeySize)
    pk[0] = sk[0]
    Array::copyOf(sk,  pubKeySize - 1)
    return new BCPicnicPublicKey(new PicnicPublicKeyParameters(params.getParameters(), pk))
    }

    public func getAlgorithm(): String {
    return "Picnic"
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

    public func getParameterSpec(): PicnicParameterSpec {
    return PicnicParameterSpec.fromName(params.getParameters().getName())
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