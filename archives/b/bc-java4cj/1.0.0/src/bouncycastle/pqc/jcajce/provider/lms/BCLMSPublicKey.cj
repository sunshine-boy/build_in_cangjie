// BCLMSPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.lms.BCLMSPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::lms

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::lms::HSSPublicKeyParameters
use bouncycastle::pqc::crypto::lms::LMSKeyParameters
use bouncycastle::pqc::crypto::lms::LMSPublicKeyParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::LMSKey
use bouncycastle::util::Arrays
use bouncycastle::util::Encodable
use std::io
use std::security

interface BCLMSPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.keyParams = (LMSKeyParameters)PublicKeyFactory.createKey(keyInfo)
    }

    public func getAlgorithm(): String {
    return "LMS"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            SubjectPublicKeyInfo pki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(keyParams);
            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCLMSPublicKey)        {
            BCLMSPublicKey otherKey = (BCLMSPublicKey)o;

            try
            {
                return Arrays.areEqual(keyParams.getEncoded(), otherKey.keyParams.getEncoded());
            }
            catch (IOException e) {
        return false;
            }
    }
    return false
    }

    public func hashCode(): Int64 {
    try        {
            return Arrays.hashCode(((Encodable)keyParams).getEncoded());
        }
    catch (IOException e)        {
            // should never happen, but...
            return -1;
        }
    }

    public func getLevels(): Int64 {
    if ((keyParams is LMSPublicKeyParameters)) {
        return 1
    }
    else        {
            return ((HSSPublicKeyParameters)keyParams).getL();
        }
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