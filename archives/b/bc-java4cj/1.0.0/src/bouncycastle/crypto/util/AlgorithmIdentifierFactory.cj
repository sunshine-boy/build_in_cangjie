// AlgorithmIdentifierFactory.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.AlgorithmIdentifierFactory
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RC2CBCParameter
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::internal::asn1::cms::CCMParameters
use bouncycastle::internal::asn1::cms::GCMParameters
use bouncycastle::internal::asn1::misc::CAST5CBCParameters
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use std::security

class AlgorithmIdentifierFactory {

    static public func generateEncryptionAlgID(encryptionOID: ASN1ObjectIdentifier, keySize: Int64, random: SecureRandom): AlgorithmIdentifier {
    if (OidCatalogue.isCBC128(encryptionOID))        {
            byte[] iv = new byte[16];

            random.nextBytes(iv);

            return new AlgorithmIdentifier(encryptionOID, new DEROctetString(iv)) {
    }
    else if (OidCatalogue.isGCM(encryptionOID))        {
            byte[] iv = new byte[12];

            random.nextBytes(iv);

            return new AlgorithmIdentifier(encryptionOID, new GCMParameters(iv, 16));
        }
    else if (OidCatalogue.isCCM(encryptionOID))        {
            byte[] iv = new byte[8];

            random.nextBytes(iv);

            return new AlgorithmIdentifier(encryptionOID, new CCMParameters(iv, 16));
        }
    else if (encryptionOID == PKCSObjectIdentifiers.des_EDE3_CBC                || encryptionOID == IDEA_CBC                || encryptionOID == OIWObjectIdentifiers.desCBC)        {
            byte[] iv = new byte[8];

            random.nextBytes(iv);

            return new AlgorithmIdentifier(encryptionOID, new DEROctetString(iv));
        }
    else if (encryptionOID == CAST5_CBC)        {
            byte[] iv = new byte[8];

            random.nextBytes(iv);

            CAST5CBCParameters cbcParams = new CAST5CBCParameters(iv, keySize);

            return new AlgorithmIdentifier(encryptionOID, cbcParams);
        }
    else if (encryptionOID == PKCSObjectIdentifiers.rc4)        {
            return new AlgorithmIdentifier(encryptionOID, DERNull.INSTANCE);
        }
    else if (encryptionOID == PKCSObjectIdentifiers.RC2_CBC)        {
            byte[] iv = new byte[8];

            random.nextBytes(iv);

            int parameterVersion;
            if (keySize < 256)
            {
                parameterVersion = rc2Table[keySize];
            }
            else
            {
                parameterVersion = keySize;
            }

            RC2CBCParameter cbcParams = new RC2CBCParameter(parameterVersion, iv);            

            return new AlgorithmIdentifier(encryptionOID, cbcParams);
        }
    else        {
            throw new IllegalArgumentException("unable to match algorithm");
        }
    }

}