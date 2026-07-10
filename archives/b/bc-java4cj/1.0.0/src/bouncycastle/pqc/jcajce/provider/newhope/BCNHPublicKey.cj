// BCNHPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.newhope.BCNHPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::newhope

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::newhope::NHPublicKeyParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::NHPublicKey
use bouncycastle::util::Arrays
use std::io

interface BCNHPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.params = (NHPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == null || !(o instanceof BCNHPublicKey)) {
        return false
    }
    let otherKey: BCNHPublicKey = (o as BCNHPublicKey)
    return Arrays.areEqual(params.getPubData(), otherKey.params.getPubData())
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(params.getPubData())
    }

    public func getAlgorithm(): String {
    return "NH"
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

    public func getPublicData(): Array<Int8> {
    return params.getPubData()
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