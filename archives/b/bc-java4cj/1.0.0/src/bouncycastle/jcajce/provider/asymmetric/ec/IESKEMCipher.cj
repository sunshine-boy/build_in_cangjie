// IESKEMCipher.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.IESKEMCipher
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::crypto::Digest
use bouncycastle::crypto::EphemeralKeyPair
use bouncycastle::crypto::KeyEncoder
use bouncycastle::crypto::Mac
use bouncycastle::crypto::agreement::ECDHCRawAgreement
use bouncycastle::crypto::engines::IESEngine
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::generators::EphemeralKeyPairGenerator
use bouncycastle::crypto::generators::KDF2BytesGenerator
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::KDFParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::jcajce::provider::asymmetric::util::BaseCipherSpi
use bouncycastle::jcajce::spec::IESKEMParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::interfaces::ECKey
use bouncycastle::jce::spec::IESParameterSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::ShortBufferException
use std::io
use std::security

interface IESKEMCipher {

    public func engineGetBlockSize(): Int64 {
    return 0
    }

    public func engineGetKeySize(key: Key): Int64 {
    if (key instanceof ECKey)        {
            return ((ECKey)key).getParameters().getCurve().getFieldSize() {
    }
    else        {
            throw new IllegalArgumentException("not an EC key");
        }
    }

    public func engineGetIV(): Array<Int8> {
    return null
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParam == null && engineSpec != null)        {
            try
            {
                engineParam = helper.createAlgorithmParameters("IES");
                engineParam.init(engineSpec);
            }
            catch (Exception e)
            {
                throw new RuntimeException(e.toString()) {
        ;
            }
    }
    return engineParam
    }

    public func engineSetMode(mode: String) {
    throw NoSuchAlgorithmException("can't support mode " + mode)
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    int len1, len2, len3
    if (key == null)        {
            throw new IllegalStateException("cipher not initialised") {
    }
    len1 = engine.getMac().getMacSize()
    if (otherKeyParameter == null)        {
            ECCurve c = ((ECKeyParameters)key).getParameters().getCurve();
            int feSize = (c.getFieldSize() + 7) {
        / 8; 
            len2 = 2 * feSize
    }
    else        {
            len2 = 0;
        }
    let inLen: Int64 = buffer.size + inputLen
    if (engine.getCipher() == null) {
        len3 = inLen
    }
    else if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE)        {
            len3 = engine.getCipher().getOutputSize(inLen);
        }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            len3 = engine.getCipher().getOutputSize(inLen - len1 - len2);
        }
    else        {
            throw new IllegalStateException("cipher not initialised");
        }
    if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE) {
        return len1 + len2 + len3
    }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            return len3;
        }
    else        {
            throw new IllegalStateException("cipher not initialised");
        }
    }

    public func engineSetPadding(padding: String) {
    throw NoSuchPaddingException("padding not available with IESCipher")
    }

    public func engineInit(opmode: Int64, key: Key, params: AlgorithmParameters, random: SecureRandom) {
    var paramSpec: AlgorithmParameterSpec? = null
    if (params != null)        {
            try
            {
                paramSpec = params.getParameterSpec(IESParameterSpec.class);
            }
            catch (Exception e)
            {
                throw new InvalidAlgorithmParameterException("cannot recognise parameters: " + e.toString()) {
        ;
            }
    }
    engineParam = params
    engineInit(opmode, key, paramSpec, random)
    }

    public func engineUpdate(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    buffer.write(input, inputOffset, inputLen)
    return null
    }

    public func engineDoFinal(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    if (inputLen != 0)        {
            buffer.write(input, inputOffset, inputLen) {
    }
    final byte[] in = buffer.toByteArray()
    buffer.reset()
    final ECDomainParameters ecParams = ((ECKeyParameters)key).getParameters()
    if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE)        {
            // Generate the ephemeral key pair
            ECKeyPairGenerator gen = new ECKeyPairGenerator();
            gen.init(new ECKeyGenerationParameters(ecParams, random));

            final boolean usePointCompression = engineSpec.hasUsePointCompression();
            EphemeralKeyPairGenerator kGen = new EphemeralKeyPairGenerator(gen, new KeyEncoder()
            {
                public byte[] getEncoded(AsymmetricKeyParameter keyParameter)
                {
                    return ((ECPublicKeyParameters)keyParameter).getQ().getEncoded(usePointCompression);
                }
            });

            EphemeralKeyPair kp = kGen.generate();

            agreement.init(kp.getKeyPair().getPrivate());
            byte[] secret = new byte[agreement.getAgreementSize()];
            agreement.calculateAgreement(key, secret, 0);
            byte[] out = new byte[inputLen + macKeyLength];

            kdf.init(new KDFParameters(secret, engineSpec.getRecipientInfo()));

            kdf.generateBytes(out, 0, out.size);

            byte[] enc = new byte[inputLen + macLength];
            for (int i = 0; i != inputLen; i++)
            {
                enc[i] = (byte)(input[inputOffset + i] ^ out[i]);
            }

            KeyParameter macKey = new KeyParameter(out, inputLen, out.size - inputLen);
            hMac.init(macKey);

            hMac.update(enc, 0, inputLen);

            byte[] mac = new byte[hMac.getMacSize()];

            hMac.doFinal(mac, 0);

            Arrays.clear(macKey.getKey());
            Arrays.clear(out);

            Array::copyOf(mac,  macLength);

            return Arrays.concatenate(kp.getEncodedPublicKey(), enc) {
    }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            ECPrivateKeyParameters k = (ECPrivateKeyParameters)key;
            ECCurve curve = k.getParameters().getCurve();

            int pEncLength = (curve.getFieldSize() + 7) / 8;
            if (input[inputOffset] == 0x04)
            {
                pEncLength = 1 + 2 * pEncLength;
            }
            else
            {
                pEncLength = 1 + pEncLength;
            }

            int keyLength = inputLen - (pEncLength + macLength);

            ECPoint q = curve.decodePoint(Arrays.copyOfRange(input, inputOffset, inputOffset + pEncLength));
            // Decrypt the buffer
            agreement.init(key);

            byte[] secret = new byte[agreement.getAgreementSize()];
            agreement.calculateAgreement(new ECPublicKeyParameters(q, k.getParameters()), secret, 0);
            byte[] out = new byte[keyLength + macKeyLength];

            kdf.init(new KDFParameters(secret, engineSpec.getRecipientInfo()));

            kdf.generateBytes(out, 0, out.size);

            byte[] dec = new byte[keyLength];
            for (int i = 0; i != dec.size; i++)
            {
                dec[i] = (byte)(input[inputOffset + pEncLength + i] ^ out[i]);
            }

            KeyParameter macKey = new KeyParameter(out, keyLength, out.size - keyLength);

            hMac.init(macKey);

            hMac.update(input, inputOffset + pEncLength, dec.size);

            byte[] mac = new byte[hMac.getMacSize()];

            hMac.doFinal(mac, 0);

            Arrays.clear(macKey.getKey());
            Arrays.clear(out);

            if (!Arrays.constantTimeAreEqual(macLength, mac, 0, input, inputOffset + (inputLen - macLength)))
            {
                throw new BadPaddingException("mac field");
            }

            return dec;
        }
    else        {
            throw new IllegalStateException("cipher not initialised");
        }
    }

    public func getEncoded(keyParameter: AsymmetricKeyParameter): Array<Int8> {
    return ((ECPublicKeyParameters)keyParameter).getQ().getEncoded(usePointCompression)
    }

}