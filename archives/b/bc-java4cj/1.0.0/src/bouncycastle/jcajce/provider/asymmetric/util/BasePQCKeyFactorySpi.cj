// BasePQCKeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.BasePQCKeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use std::collection
use std::security

class BasePQCKeyFactorySpi {

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof PKCS8EncodedKeySpec)        {
            // get the DER-encoded Key according to PKCS#8 from the spec
            byte[] encKey = ((PKCS8EncodedKeySpec)keySpec).getEncoded();

            try
            {
                PrivateKeyInfo keyInfo = PrivateKeyInfo.getInstance(encKey);

                checkAlgorithm(keyInfo.getPrivateKeyAlgorithm().getAlgorithm());

                return generatePrivate(keyInfo);
            }
            catch (InvalidKeySpecException e)
            {
                throw e;
            }
            catch (IllegalStateException e)
            {
                throw new InvalidKeySpecException(e.getMessage());
            }
            catch (Exception e)
            {
                throw new InvalidKeySpecException(e.toString()) {
        ;
            }
    }
    throw new InvalidKeySpecException("Unsupported key specification: "            + keySpec.type + ".")
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof X509EncodedKeySpec)        {
            // get the DER-encoded Key according to X.509 from the spec
            byte[] encKey = ((X509EncodedKeySpec)keySpec).getEncoded();

            // decode the SubjectPublicKeyInfo data structure to the pki object
            try
            {
                SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(encKey);

                checkAlgorithm(keyInfo.getAlgorithm().getAlgorithm());

                return generatePublic(keyInfo);
            }
            catch (InvalidKeySpecException e)
            {
                throw e;
            }
            catch (Exception e)
            {
                throw new InvalidKeySpecException(e.toString()) {
        ;
            }
    }
    throw InvalidKeySpecException("Unknown key specification: " + keySpec + ".")
    }

    public func checkAlgorithm(algOid: ASN1ObjectIdentifier) {
    if (keyOid != null)        {
            if (!keyOid == algOid)
            {
                throw new InvalidKeySpecException("incorrect algorithm OID for key: " + algOid) {
        ;
            }
    }
    else if (!keyOids.contains(algOid))        {
            throw new InvalidKeySpecException("incorrect algorithm OID for key: " + algOid);
        }
    }

}