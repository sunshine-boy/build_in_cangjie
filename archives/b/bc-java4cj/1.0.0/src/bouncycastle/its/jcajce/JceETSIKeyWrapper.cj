// JceETSIKeyWrapper.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.JceETSIKeyWrapper
// 模块: bouncycastle::its::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::its::ETSIKeyWrapper
use bouncycastle::jcajce::spec::IESKEMParameterSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::oer::its::ieee1609dot2::EncryptedDataEncryptionKey
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP256CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EciesP256EncryptedKey
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use javax::crypto::spec::SecretKeySpec
use std::security

interface JceETSIKeyWrapper {

    public func wrap(secretKey: Array<Int8>): EncryptedDataEncryptionKey {
    try        {
            Cipher etsiKem = helper.createCipher("ETSIKEMwithSHA256");
            etsiKem.init(Cipher.WRAP_MODE, recipientKey, new IESKEMParameterSpec(recipientHash, true));
            byte[] wrappedKey = etsiKem.wrap(new SecretKeySpec(secretKey, "AES"));

            int size = (recipientKey.getParams().getCurve().getField().getFieldSize() + 7) / 8;

            if (wrappedKey[0] == 0x04)
            {
                size = 2 * size + 1;
            }
            else
            {
                size = size + 1;
            }

            SubjectPublicKeyInfo pkInfo = SubjectPublicKeyInfo.getInstance(recipientKey.getEncoded());
            ASN1ObjectIdentifier curveID = ASN1ObjectIdentifier.getInstance(pkInfo.getAlgorithm().getParameters());

            EciesP256EncryptedKey key = EciesP256EncryptedKey.builder()
                .setV(EccP256CurvePoint.createEncodedPoint(Arrays.copyOfRange(wrappedKey, 0, size)))
                .setC(Arrays.copyOfRange(wrappedKey, size, size + secretKey.size))
                .setT(Arrays.copyOfRange(wrappedKey, size + secretKey.size, wrappedKey.size))
                .createEciesP256EncryptedKey();

            if (curveID == SECObjectIdentifiers.secp256r1)
            {
                return EncryptedDataEncryptionKey.eciesNistP256(key);
            }
            else if (curveID == TeleTrusTObjectIdentifiers.brainpoolP256r1)
            {
                return EncryptedDataEncryptionKey.eciesBrainpoolP256r1(key);
            }
            else
            {
                throw new IllegalStateException("recipient key curve is not P-256 or Brainpool P256r1");
            }


        }
    catch (Exception ex)        {
            throw new RuntimeException(ex.getMessage(), ex);
        }
    }

    public func setProvider(provider: Provider): Builder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(): JceETSIKeyWrapper {
    return JceETSIKeyWrapper(recipientKey, recipientHash, helper)
    }

}