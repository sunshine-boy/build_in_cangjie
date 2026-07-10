// BCSphincs256PrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sphincs.BCSphincs256PrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::sphincs

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::asn1::SPHINCS256KeyParams
use bouncycastle::pqc::crypto::sphincs::SPHINCSPrivateKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::SPHINCSKey
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCSphincs256PrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.treeDigest = SPHINCS256KeyParams.getInstance(keyInfo.getPrivateKeyAlgorithm().getParameters()).getTreeDigest().getAlgorithm()
    this.params = (SPHINCSPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCSphincs256PrivateKey)        {
            BCSphincs256PrivateKey otherKey = (BCSphincs256PrivateKey)o;

            return treeDigest == otherKey.treeDigest & Arrays.constantTimeAreEqual(params.getKeyData(), otherKey.params.getKeyData()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    // SPHINCS-256 public root cannot be reconstructed from the private key without package-private Tree routines.
    outines.        return treeDigest.hash()
    }

    public func getAlgorithm(): String {
    return "SPHINCS-256"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            PrivateKeyInfo pki;
            if (params.getTreeDigest() != null)
            {
                pki = PrivateKeyInfoFactory.createPrivateKeyInfo(params, attributes);
            }
            else
            {
                AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(PQCObjectIdentifiers.sphincs256,
                    new SPHINCS256KeyParams(new AlgorithmIdentifier(treeDigest)));
                pki = new PrivateKeyInfo(algorithmIdentifier, new DEROctetString(params.getKeyData()), attributes);
            }

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getKeyData(): Array<Int8> {
    return params.getKeyData()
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