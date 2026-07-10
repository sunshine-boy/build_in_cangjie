// BCCMCEPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.cmce.BCCMCEPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::cmce

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::params::CMCEPrivateKeyParameters
use bouncycastle::crypto::util::PrivateKeyFactory
use bouncycastle::crypto::util::PrivateKeyInfoFactory
use bouncycastle::jcajce::interfaces::CMCEPrivateKey
use bouncycastle::jcajce::spec::CMCEParameterSpec
use bouncycastle::util::Arrays
use std::io

interface BCCMCEPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.params = (CMCEPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    this.algorithm = CMCEParameterSpec.fromName(params.getParameters().getName()).getName()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCCMCEPrivateKey)        {
            BCCMCEPrivateKey otherKey = (BCCMCEPrivateKey)o;

            return Arrays.constantTimeAreEqual(this.getEncoded(), otherKey.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    // ISO CMCE private keys do not embed the public key and pk reconstruction is not exposed on CMCEEngine.
    EEngine.        return getAlgorithm().hashCode()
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

    public func getParameterSpec(): CMCEParameterSpec {
    return CMCEParameterSpec.fromName(params.getParameters().getName())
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