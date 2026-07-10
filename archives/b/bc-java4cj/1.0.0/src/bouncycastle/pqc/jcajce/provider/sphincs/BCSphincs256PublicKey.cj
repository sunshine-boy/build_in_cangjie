// BCSphincs256PublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sphincs.BCSphincs256PublicKey
// 模块: bouncycastle::pqc::jcajce::provider::sphincs

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::asn1::SPHINCS256KeyParams
use bouncycastle::pqc::crypto::sphincs::SPHINCSPublicKeyParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::SPHINCSKey
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCSphincs256PublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.treeDigest = SPHINCS256KeyParams.getInstance(keyInfo.getAlgorithm().getParameters()).getTreeDigest().getAlgorithm()
    this.params = (SPHINCSPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCSphincs256PublicKey)        {
            BCSphincs256PublicKey otherKey = (BCSphincs256PublicKey)o;

            return treeDigest == otherKey.treeDigest && Arrays.areEqual(params.getKeyData(), otherKey.params.getKeyData()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return treeDigest.hash() + 37 * Arrays.hashCode(params.getKeyData())
    }

    public func getAlgorithm(): String {
    return "SPHINCS-256"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            SubjectPublicKeyInfo pki;

            if (params.getTreeDigest() != null)
            {
                pki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(params);
            }
            else
            {
                AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(PQCObjectIdentifiers.sphincs256, new SPHINCS256KeyParams(new AlgorithmIdentifier(treeDigest)));
                pki = new SubjectPublicKeyInfo(algorithmIdentifier, params.getKeyData());
            }

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getKeyData(): Array<Int8> {
    return params.getKeyData()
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