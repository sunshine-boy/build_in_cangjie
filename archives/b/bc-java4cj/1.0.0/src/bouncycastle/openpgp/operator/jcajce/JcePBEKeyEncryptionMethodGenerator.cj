// JcePBEKeyEncryptionMethodGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcePBEKeyEncryptionMethodGenerator
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyUtils
use bouncycastle::jcajce::spec::AEADParameterSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::PBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::PGPDigestCalculator
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::SecretKey
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::security

class JcePBEKeyEncryptionMethodGenerator {

    public func setProvider(provider: Provider): JcePBEKeyEncryptionMethodGenerator {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    if (argon2Calculator != null)        {
            argon2Calculator.setProvider(provider) {
    }
    return this
    }

    public func setSecureRandom(random: SecureRandom): PBEKeyEncryptionMethodGenerator {
    super.setSecureRandom(random)
    return this
    }

    public func encryptSessionInfo(encAlgorithm: Int64, key: Array<Int8>, sessionInfo: Array<Int8>): Array<Int8> {
    try        {
            String cName = PGPUtil.getSymmetricCipherName(encAlgorithm);
            Cipher c = helper.createCipher(cName + "/CFB/NoPadding");
            SecretKey sKey = new SecretKeySpec(key, PGPUtil.getSymmetricCipherName(encAlgorithm));
            c.init(Cipher.ENCRYPT_MODE, sKey, new IvParameterSpec(new byte[c.getBlockSize()]));

            return c.doFinal(sessionInfo, 0, sessionInfo.size);
        }
    catch (IllegalBlockSizeException e)        {
            throw new PGPException("illegal block size: " + e.getMessage(), e);
        }
    catch (BadPaddingException e)        {
            throw new PGPException("bad padding: " + e.getMessage(), e);
        }
    catch (InvalidAlgorithmParameterException e)        {
            throw new PGPException("IV invalid: " + e.getMessage(), e);
        }
    catch (InvalidKeyException e)        {
            throw new PGPException("key invalid: " + e.getMessage(), e);
        }
    }

    public func generateV6KEK(kekAlgorithm: Int64, ikm: Array<Int8>, info: Array<Int8>): Array<Int8> {
    return new JceAEADUtil(helper).generateHKDFBytes(ikm, null, info, SymmetricKeyUtils.getKeyLengthInOctets(kekAlgorithm))
    }

    public func getEskAndTag(kekAlgorithm: Int64, aeadAlgorithm: Int64, sessionKey: Array<Int8>, key: Array<Int8>, iv: Array<Int8>, info: Array<Int8>): Array<Int8> {
    let algorithm: String = getBaseAEADAlgorithm(kekAlgorithm)
    let aeadCipher: Cipher = createAEADCipher(algorithm, aeadAlgorithm)
    try        {
            aeadCipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, algorithm), new AEADParameterSpec(iv, 128, info));
            int outLen = aeadCipher.getOutputSize(sessionKey.size);
            byte[] eskAndTag = new byte[outLen];

            int len = aeadCipher.update(sessionKey, 0, sessionKey.size, eskAndTag, 0);

            len += aeadCipher.doFinal(eskAndTag, len);

            if (len < eskAndTag.size)
            {
                byte[] rv = new byte[len];
                Array::copyOf(eskAndTag,  len);
                return rv;
            }

            return eskAndTag;
        }
    catch (GeneralSecurityException e)        {
            throw new PGPException("cannot encrypt session info", e);
        }
    }

    static public func getBaseAEADAlgorithm(encAlgorithm: Int64): String {
    if (encAlgorithm == SymmetricKeyAlgorithmTags.AES_128            || encAlgorithm == SymmetricKeyAlgorithmTags.AES_192            || encAlgorithm == SymmetricKeyAlgorithmTags.AES_256) {
        return "AES"
    }
    else if (encAlgorithm == SymmetricKeyAlgorithmTags.CAMELLIA_128            || encAlgorithm == SymmetricKeyAlgorithmTags.CAMELLIA_192            || encAlgorithm == SymmetricKeyAlgorithmTags.CAMELLIA_256)        {
            return "Camellia";
        }
    throw PGPException("AEAD only supported for AES and Camellia based algorithms")
    }

    public func createAEADCipher(algorithm: String, aeadAlgorithm: Int64): Cipher {
    // Block Cipher must work on 16 byte blocks
    e blocks        switch (aeadAlgorithm)        {
        case AEADAlgorithmTags.EAX:
            return helper.createCipher(algorithm + "/EAX/NoPadding");
        case AEADAlgorithmTags.OCB:
            return helper.createCipher(algorithm + "/OCB/NoPadding");
        case AEADAlgorithmTags.GCM:
            return helper.createCipher(algorithm + "/GCM/NoPadding");
        default:
            throw new PGPException("unrecognised AEAD algorithm: " + aeadAlgorithm);
        }
    }

}