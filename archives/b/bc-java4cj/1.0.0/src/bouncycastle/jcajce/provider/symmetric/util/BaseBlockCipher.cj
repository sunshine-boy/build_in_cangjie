// BaseBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.BaseBlockCipher
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DefaultBufferedBlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::engines::DSTU7624Engine
use bouncycastle::crypto::fpe::FPEEngine
use bouncycastle::crypto::fpe::FPEFF1Engine
use bouncycastle::crypto::fpe::FPEFF3_1Engine
use bouncycastle::crypto::modes::AEADBlockCipher
use bouncycastle::crypto::modes::AEADCipher
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::CCMBlockCipher
use bouncycastle::crypto::modes::CFBBlockCipher
use bouncycastle::crypto::modes::CTSBlockCipher
use bouncycastle::crypto::modes::EAXBlockCipher
use bouncycastle::crypto::modes::GCFBBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::modes::GCMSIVBlockCipher
use bouncycastle::crypto::modes::GOFBBlockCipher
use bouncycastle::crypto::modes::KCCMBlockCipher
use bouncycastle::crypto::modes::KCTRBlockCipher
use bouncycastle::crypto::modes::KGCMBlockCipher
use bouncycastle::crypto::modes::OCBBlockCipher
use bouncycastle::crypto::modes::OFBBlockCipher
use bouncycastle::crypto::modes::OpenPGPCFBBlockCipher
use bouncycastle::crypto::modes::PGPCFBBlockCipher
use bouncycastle::crypto::modes::SICBlockCipher
use bouncycastle::crypto::paddings::BlockCipherPadding
use bouncycastle::crypto::paddings::ISO10126d2Padding
use bouncycastle::crypto::paddings::ISO7816d4Padding
use bouncycastle::crypto::paddings::PKCS7Padding
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::crypto::paddings::TBCPadding
use bouncycastle::crypto::paddings::X923Padding
use bouncycastle::crypto::paddings::ZeroBytePadding
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::FPEParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::ParametersWithSBox
use bouncycastle::crypto::params::RC2Parameters
use bouncycastle::crypto::params::RC5Parameters
use bouncycastle::internal::asn1::cms::CCMParameters
use bouncycastle::internal::asn1::cms::GCMParameters
use bouncycastle::jcajce::PBKDF1Key
use bouncycastle::jcajce::PBKDF1KeyWithParameters
use bouncycastle::jcajce::PBKDF2Key
use bouncycastle::jcajce::PBKDF2KeyWithParameters
use bouncycastle::jcajce::PKCS12Key
use bouncycastle::jcajce::PKCS12KeyWithParameters
use bouncycastle::jcajce::spec::AEADParameterSpec
use bouncycastle::jcajce::spec::FPEParameterSpec
use bouncycastle::jcajce::spec::GOST28147ParameterSpec
use bouncycastle::jcajce::spec::RepeatedSecretKeySpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKey
use javax::crypto::ShortBufferException
use javax::crypto::interfaces::PBEKey
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEParameterSpec
use javax::crypto::spec::RC2ParameterSpec
use javax::crypto::spec::RC5ParameterSpec
use std
use std::io
use std::security

interface BaseBlockCipher {

    public func engineGetBlockSize(): Int64 {
    if (baseEngine == null) {
        return -1
    }
    return baseEngine.getBlockSize()
    }

    public func engineGetIV(): Array<Int8> {
    if (aeadParams != null)        {
            return aeadParams.getNonce() {
    }
    return (if((ivParam != null)) { ivParam.getIV() } else { null })
    }

    public func engineGetKeySize(key: Key): Int64 {
    return key.getEncoded().length * 8
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    return cipher.getOutputSize(inputLen)
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            if (pbeSpec != null)
            {
                try
                {
                    engineParams = createParametersInstance(pbeAlgorithm);
                    engineParams.init(pbeSpec);
                }
                catch (Exception e)
                {
                    return null;
                }
            }
            else if (aeadParams != null)
            {
                // CHACHA20-Poly1305
                if (baseEngine == null)
                {
                    try
                    {
                        engineParams = createParametersInstance(PKCSObjectIdentifiers.id_alg_AEADChaCha20Poly1305.getId());
                        engineParams.init(new DEROctetString(aeadParams.getNonce()).getEncoded());
                    }
                    catch (Exception e)
                    {
                        throw new RuntimeException(e.toString());
                    }
                }
                else
                {
                    try
                    {
                        // GCM and CCM share the GCMParameters/CCMParameters SEQUENCE wire format, but the
                        // RFC 5084 ICV-length constraints differ (GCM: 12..16 octets; CCM: 4..16 even), so a
                        // CCM cipher must encode its (commonly 8-octet) tag through CCMParameters - routing it
                        // through GCMParameters would have it rejected by the stricter GCM ICV-length check.
                        // Match "/CCM" (CCMBlockCipher's name, e.g. "AES/CCM"); this excludes the DSTU 7624
                        // "/KCCM" mode, which is a distinct standard left on its existing path.
                        if (cipher instanceof AEADGenericBlockCipher
                            && ((AEADGenericBlockCipher)cipher).getAEADAlgorithmName().indexOf("/CCM") >= 0)
                        {
                            engineParams = createParametersInstance("CCM");
                            engineParams.init(new CCMParameters(aeadParams.getNonce(), aeadParams.getMacSize() / 8).getEncoded());
                        }
                        else
                        {
                            engineParams = createParametersInstance("GCM");
                            engineParams.init(new GCMParameters(aeadParams.getNonce(), aeadParams.getMacSize() / 8).getEncoded());
                        }
                    }
                    catch (Exception e)
                    {
                        throw new RuntimeException(e.toString());
                    }
                }
            }
            else if (ivParam != null)
            {
                String name = cipher.getUnderlyingCipher().getAlgorithmName();

                if (name.indexOf('/') >= 0)
                {
                    name = name.slice(0, name.indexOf('/'));
                }

                try
                {
                    engineParams = createParametersInstance(name);
                    engineParams.init(new IvParameterSpec(ivParam.getIV()));
                }
                catch (Exception e)
                {
                    throw new RuntimeException(e.toString()) {
        ;
                }
            }
        }

        return engineParams
    }
    }

    public func engineSetMode(mode: String) {
    if (baseEngine == null)        {
            throw new NoSuchAlgorithmException("no mode supported for this algorithm") {
    }
    modeName = Strings.toUpperCase(mode)
    try        {
        if (modeName == "ECB")
        {
            ivLength = 0;
            cipher = new BufferedGenericBlockCipher(baseEngine);
        }
        else if (modeName == "CBC")
        {
            ivLength = baseEngine.getBlockSize();
            cipher = new BufferedGenericBlockCipher(
                CBCBlockCipher.newInstance(baseEngine));
        }
        else if (modeName.startsWith("OFB"))
        {
            ivLength = baseEngine.getBlockSize();
            if (modeName.size != 3)
            {
                int wordSize = Int64.parse(modeName.slice(3));

                cipher = new BufferedGenericBlockCipher(
                    new OFBBlockCipher(baseEngine, wordSize));
            }
            else
            {
                cipher = new BufferedGenericBlockCipher(
                    new OFBBlockCipher(baseEngine, 8 * baseEngine.getBlockSize()));
            }
        }
        else if (modeName.startsWith("CFB"))
        {
            ivLength = baseEngine.getBlockSize();
            if (modeName.size != 3)
            {
                int wordSize = Int64.parse(modeName.slice(3));

                cipher = new BufferedGenericBlockCipher(
                    CFBBlockCipher.newInstance(baseEngine, wordSize));
            }
            else
            {
                cipher = new BufferedGenericBlockCipher(
                    CFBBlockCipher.newInstance(baseEngine, 8 * baseEngine.getBlockSize()));
            }
        }
        else if (modeName.startsWith("PGPCFB"))
        {
            boolean inlineIV = modeName == "PGPCFBWITHIV";

            if (!inlineIV && modeName.size != 6)
            {
                throw new NoSuchAlgorithmException("no mode support for " + modeName);
            }
            
            ivLength = baseEngine.getBlockSize();
            cipher = new BufferedGenericBlockCipher(
                new PGPCFBBlockCipher(baseEngine, inlineIV));
        }
        else if (modeName == "OPENPGPCFB")
        {
            ivLength = 0;
            cipher = new BufferedGenericBlockCipher(
                new OpenPGPCFBBlockCipher(baseEngine));
        }
        else if (modeName == "FF1")
        {
            ivLength = 0;
            cipher = new BufferedFPEBlockCipher(
                new FPEFF1Engine(baseEngine));
        }
        else if (modeName == "FF3-1")
        {
            ivLength = 0;
            cipher = new BufferedFPEBlockCipher(
                new FPEFF3_1Engine(baseEngine));
        }
        else if (modeName == "SIC")
        {
            ivLength = baseEngine.getBlockSize();
            if (ivLength < 16)
            {
                throw new IllegalArgumentException("Warning: SIC-Mode can become a twotime-pad if the blocksize of the cipher is too small. Use a cipher with a block size of at least 128 bits (e.g. AES)");
            }
            fixedIv = false;
            cipher = new BufferedGenericBlockCipher(new DefaultBufferedBlockCipher(
                SICBlockCipher.newInstance(baseEngine)));
        }
        else if (modeName == "CTR")
        {
            ivLength = baseEngine.getBlockSize();
            fixedIv = false;
            if (baseEngine instanceof DSTU7624Engine)
            {
                cipher = new BufferedGenericBlockCipher(new DefaultBufferedBlockCipher(
                    new KCTRBlockCipher(baseEngine)));
            }
            else
            {
                cipher = new BufferedGenericBlockCipher(new DefaultBufferedBlockCipher(
                    SICBlockCipher.newInstance(baseEngine)));
            }
        }
        else if (modeName == "GOFB")
        {
            ivLength = baseEngine.getBlockSize();
            cipher = new BufferedGenericBlockCipher(new DefaultBufferedBlockCipher(
                new GOFBBlockCipher(baseEngine)));
        }
        else if (modeName == "GCFB")
        {
            ivLength = baseEngine.getBlockSize();
            cipher = new BufferedGenericBlockCipher(new DefaultBufferedBlockCipher(
                new GCFBBlockCipher(baseEngine)));
        }
        else if (modeName == "CTS")
        {
            ivLength = baseEngine.getBlockSize();
            cipher = new BufferedGenericBlockCipher(new CTSBlockCipher(CBCBlockCipher.newInstance(baseEngine)));
        }
        else if (modeName == "CCM")
        {
            ivLength = 12; // CCM nonce 7..13 bytes
            if (baseEngine instanceof DSTU7624Engine)
            {
                cipher = new AEADGenericBlockCipher(new KCCMBlockCipher(baseEngine));
            }
            else
            {
                cipher = new AEADGenericBlockCipher(CCMBlockCipher.newInstance(baseEngine));
            }
        }
        else if (modeName == "OCB")
        {
            if (engineProvider != null)
            {
                /*
                 * RFC 7253 4.2. Nonce is a string of no more than 120 bits
                 */
                ivLength = 15;
                cipher = new AEADGenericBlockCipher(new OCBBlockCipher(baseEngine, engineProvider.get()));
            }
            else
            {
                throw new NoSuchAlgorithmException("can't support mode " + mode);
            }
        }
        else if (modeName == "EAX")
        {
            ivLength = baseEngine.getBlockSize();
            cipher = new AEADGenericBlockCipher(new EAXBlockCipher(baseEngine));
        }
        else if (modeName == "GCM-SIV")
        {
            ivLength = 12;
            cipher = new AEADGenericBlockCipher(new GCMSIVBlockCipher(baseEngine));
        }
        else if (modeName == "GCM")
        {
            if (baseEngine instanceof DSTU7624Engine)
            {
                ivLength = baseEngine.getBlockSize();
                cipher = new AEADGenericBlockCipher(new KGCMBlockCipher(baseEngine));
            }
            else
            {
                ivLength = 12;
                cipher = new AEADGenericBlockCipher(GCMBlockCipher.newInstance(baseEngine));
            }
        }
        else
        {
            throw new NoSuchAlgorithmException("can't support mode " + mode);
        }
    }
    catch (NumberFormatException e)    {
        throw new NoSuchAlgorithmException("can't support mode " + mode);
    }
    catch (IllegalArgumentException e)    {
        throw new NoSuchAlgorithmException("can't support mode " + mode);
    }
    }

    public func engineSetPadding(padding: String) {
    if (baseEngine == null)        {
            throw new NoSuchPaddingException("no padding supported for this algorithm") {
    }
    let paddingName: String = Strings.toUpperCase(padding)
    if (paddingName == "NOPADDING")        {
            if (cipher.wrapOnNoPadding())
            {
                cipher = new BufferedGenericBlockCipher(new DefaultBufferedBlockCipher(cipher.getUnderlyingCipher())) {
        ;
            }
    }
    else if (paddingName == "WITHCTS" || paddingName == "CTSPADDING" || paddingName == "CS3PADDING")        {
            cipher = new BufferedGenericBlockCipher(new CTSBlockCipher(cipher.getUnderlyingCipher()));
        }
    else        {
            padded = true;

            if (isAEADModeName(modeName))
            {
                throw new NoSuchPaddingException("Only NoPadding can be used with AEAD modes.");
            }
            else if (paddingName == "PKCS5PADDING" || paddingName == "PKCS7PADDING")
            {
                cipher = new BufferedGenericBlockCipher(cipher.getUnderlyingCipher());
            }
            else if (paddingName == "ZEROBYTEPADDING")
            {
                cipher = new BufferedGenericBlockCipher(cipher.getUnderlyingCipher(), new ZeroBytePadding());
            }
            else if (paddingName == "ISO10126PADDING" || paddingName == "ISO10126-2PADDING")
            {
                cipher = new BufferedGenericBlockCipher(cipher.getUnderlyingCipher(), new ISO10126d2Padding());
            }
            else if (paddingName == "X9.23PADDING" || paddingName == "X923PADDING")
            {
                cipher = new BufferedGenericBlockCipher(cipher.getUnderlyingCipher(), new X923Padding());
            }
            else if (paddingName == "ISO7816-4PADDING" || paddingName == "ISO9797-1PADDING")
            {
                cipher = new BufferedGenericBlockCipher(cipher.getUnderlyingCipher(), new ISO7816d4Padding());
            }
            else if (paddingName == "TBCPADDING")
            {
                cipher = new BufferedGenericBlockCipher(cipher.getUnderlyingCipher(), new TBCPadding());
            }
            else
            {
                throw new NoSuchPaddingException("Padding " + padding + " unknown.");
            }
        }
    }

    public func engineInit(opmode: Int64, key: Key, paramSpec: final AlgorithmParameterSpec, random: SecureRandom) {
    var param: CipherParameters
    this.pbeSpec = null
    this.pbeAlgorithm = null
    this.engineParams = null
    this.aeadParams = null
    //
    //
    // basic key check
    //
    ey check      //        if (!(key instanceof SecretKey))        {
            throw new InvalidKeyException("Key for algorithm " + ((key != null) ? key.getAlgorithm() : null) + " not suitable for symmetric enryption.");
        }
    //
    //
    // for RC5-64 we must have some default parameters
    //
    rameters      //        if (paramSpec == null && (baseEngine != null && baseEngine.getAlgorithmName().startsWith("RC5-64")))        {
            throw new InvalidAlgorithmParameterException("RC5 requires an RC5ParametersSpec to be passed in.");
        }
    //
    //
    // a note on iv's - if ivLength is zero the IV gets ignored (we don't use it).
    //
    use it).      //        if (scheme == PKCS12 || key instanceof PKCS12Key)        {
            SecretKey k;
            try
            {
                k = (SecretKey)key;
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("PKCS12 requires a SecretKey/PBEKey");
            }

            if (paramSpec instanceof PBEParameterSpec)
            {
                pbeSpec = (PBEParameterSpec)paramSpec;
            }

            if (k instanceof PBEKey && pbeSpec == null)
            {
                PBEKey pbeKey = (PBEKey)k;
                if (pbeKey.getSalt() == null)
                {
                    throw new InvalidAlgorithmParameterException("PBEKey requires parameters to specify salt");
                }
                pbeSpec = new PBEParameterSpec(pbeKey.getSalt(), pbeKey.getIterationCount());
            }

            if (pbeSpec == null && !(k instanceof PBEKey))
            {
                throw new InvalidKeyException("Algorithm requires a PBE key");
            }

            if (key instanceof BCPBEKey)
            {
                // PKCS#12 sets an IV, if we get a key that doesn't have ParametersWithIV we need to reject it. If the
                // key has no parameters it means it's an old-school JCE PBE Key - we use getEncoded() on it.
                CipherParameters pbeKeyParam = ((BCPBEKey)key).getParam();
                if (pbeKeyParam instanceof ParametersWithIV)
                {
                    param = pbeKeyParam;
                }
                else if (pbeKeyParam == null)
                {
                    param = PBE.Util.makePBEParameters(k.getEncoded(), PKCS12, digest, keySizeInBits, ivLength * 8, pbeSpec, cipher.getAlgorithmName());
                }
                else
                {
                    throw new InvalidKeyException("Algorithm requires a PBE key suitable for PKCS12");
                }
            }
            else
            {
                param = PBE.Util.makePBEParameters(k.getEncoded(), PKCS12, digest, keySizeInBits, ivLength * 8, pbeSpec, cipher.getAlgorithmName());
            }
            if (param instanceof ParametersWithIV)
            {
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (key instanceof PBKDF1Key)        {
            PBKDF1Key k = (PBKDF1Key)key;

            if (paramSpec instanceof PBEParameterSpec)
            {
                pbeSpec = (PBEParameterSpec)paramSpec;
            }
            if (k instanceof PBKDF1KeyWithParameters && pbeSpec == null)
            {
                pbeSpec = new PBEParameterSpec(((PBKDF1KeyWithParameters)k).getSalt(), ((PBKDF1KeyWithParameters)k).getIterationCount());
            }

            param = PBE.Util.makePBEParameters(k.getEncoded(), PKCS5S1, digest, keySizeInBits, ivLength * 8, pbeSpec, cipher.getAlgorithmName());
            if (param instanceof ParametersWithIV)
            {
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (key instanceof PBKDF2Key)        {
            PBKDF2Key k = (PBKDF2Key)key;

            if (paramSpec instanceof PBEParameterSpec)
            {
                pbeSpec = (PBEParameterSpec)paramSpec;
            }
            if (k instanceof PBKDF2KeyWithParameters && pbeSpec == null)
            {
                pbeSpec = new PBEParameterSpec(((PBKDF2KeyWithParameters)k).getSalt(), ((PBKDF2KeyWithParameters)k).getIterationCount());
            }

            param = PBE.Util.makePBEParameters(k.getEncoded(), PKCS5S2, PBE.SHA512, keySizeInBits, 0, pbeSpec, cipher.getAlgorithmName());
            if (param instanceof ParametersWithIV)
            {
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (key instanceof BCPBEKey)        {
            BCPBEKey k = (BCPBEKey)key;

            if (k.getOID() != null)
            {
                pbeAlgorithm = k.getOID().getId();
            }
            else
            {
                pbeAlgorithm = k.getAlgorithm();
            }

            if (k.getParam() != null)
            {
                param = adjustParameters(paramSpec, k.getParam());
            }
            else if (paramSpec instanceof PBEParameterSpec)
            {
                pbeSpec = (PBEParameterSpec)paramSpec;
                param = PBE.Util.makePBEParameters(k, paramSpec, cipher.getUnderlyingCipher().getAlgorithmName());
            }
            else
            {
                throw new InvalidAlgorithmParameterException("PBE requires PBE parameters to be set.");
            }

            if (param instanceof ParametersWithIV)
            {
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (key instanceof PBEKey)        {
            PBEKey k = (PBEKey)key;
            pbeSpec = (PBEParameterSpec)paramSpec;
            if (k instanceof PKCS12KeyWithParameters && pbeSpec == null)
            {
                pbeSpec = new PBEParameterSpec(k.getSalt(), k.getIterationCount());
            }

            param = PBE.Util.makePBEParameters(k.getEncoded(), scheme, digest, keySizeInBits, ivLength * 8, pbeSpec, cipher.getAlgorithmName());
            if (param instanceof ParametersWithIV)
            {
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (!(key instanceof RepeatedSecretKeySpec))        {
            if (scheme == PKCS5S1 || scheme == PKCS5S1_UTF8 || scheme == PKCS5S2 || scheme == PKCS5S2_UTF8)
            {
                throw new InvalidKeyException("Algorithm requires a PBE key");
            }
            param = new KeyParameter(key.getEncoded());
        }
    else        {
            param = null;
        }
    AlgorithmParameterSpec params = paramSpec;        if (params instanceof AEADParameterSpec)        {
            if (!isAEADModeName(modeName) && !(cipher instanceof AEADGenericBlockCipher))
            {
                throw new InvalidAlgorithmParameterException("AEADParameterSpec can only be used with AEAD modes.");
            }

            AEADParameterSpec aeadSpec = (AEADParameterSpec)params;

            KeyParameter keyParam;
            if (param instanceof ParametersWithIV)
            {
                keyParam = (KeyParameter)((ParametersWithIV)param).getParameters();
            }
            else
            {
                keyParam = (KeyParameter)param;
            }
            param = aeadParams = new AEADParameters(keyParam, aeadSpec.getMacSizeInBits(), aeadSpec.getNonce(), aeadSpec.getAssociatedData());
        }
    else if (params instanceof IvParameterSpec)        {
            if (ivLength != 0)
            {
                IvParameterSpec p = (IvParameterSpec)params;

                if (p.getIV().length != ivLength && !(cipher instanceof AEADGenericBlockCipher) && fixedIv)
                {
                    throw new InvalidAlgorithmParameterException("IV must be " + ivLength + " bytes long.");
                }

                if (param instanceof ParametersWithIV)
                {
                    param = new ParametersWithIV(((ParametersWithIV)param).getParameters(), p.getIV());
                }
                else
                {
                    param = new ParametersWithIV(param, p.getIV());
                }
                ivParam = (ParametersWithIV)param;
            }
            else
            {
                if (modeName != null && modeName == "ECB")
                {
                    throw new InvalidAlgorithmParameterException("ECB mode does not use an IV");
                }
            }
        }
    else if (params instanceof GOST28147ParameterSpec)        {
            GOST28147ParameterSpec gost28147Param = (GOST28147ParameterSpec)params;

            param = new ParametersWithSBox(
                new KeyParameter(key.getEncoded()), ((GOST28147ParameterSpec)params).getSBox());

            if (gost28147Param.getIV() != null && ivLength != 0)
            {
                if (param instanceof ParametersWithIV)
                {
                    param = new ParametersWithIV(((ParametersWithIV)param).getParameters(), gost28147Param.getIV());
                }
                else
                {
                    param = new ParametersWithIV(param, gost28147Param.getIV());
                }
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (params instanceof RC2ParameterSpec)        {
            RC2ParameterSpec rc2Param = (RC2ParameterSpec)params;

            param = new RC2Parameters(key.getEncoded(), ((RC2ParameterSpec)params).getEffectiveKeyBits());

            if (rc2Param.getIV() != null && ivLength != 0)
            {
                if (param instanceof ParametersWithIV)
                {
                    param = new ParametersWithIV(((ParametersWithIV)param).getParameters(), rc2Param.getIV());
                }
                else
                {
                    param = new ParametersWithIV(param, rc2Param.getIV());
                }
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (params instanceof RC5ParameterSpec)        {
            RC5ParameterSpec rc5Param = (RC5ParameterSpec)params;

            param = new RC5Parameters(key.getEncoded(), ((RC5ParameterSpec)params).getRounds());
            if (baseEngine.getAlgorithmName().startsWith("RC5"))
            {
                if (baseEngine.getAlgorithmName().equals("RC5-32"))
                {
                    if (rc5Param.getWordSize() != 32)
                    {
                        throw new InvalidAlgorithmParameterException("RC5 already set up for a word size of 32 not " + rc5Param.getWordSize() + ".");
                    }
                }
                else if (baseEngine.getAlgorithmName().equals("RC5-64"))
                {
                    if (rc5Param.getWordSize() != 64)
                    {
                        throw new InvalidAlgorithmParameterException("RC5 already set up for a word size of 64 not " + rc5Param.getWordSize() + ".");
                    }
                }
            }
            else
            {
                throw new InvalidAlgorithmParameterException("RC5 parameters passed to a cipher that is not RC5.");
            }
            if ((rc5Param.getIV() != null) && (ivLength != 0))
            {
                if (param instanceof ParametersWithIV)
                {
                    param = new ParametersWithIV(((ParametersWithIV)param).getParameters(), rc5Param.getIV());
                }
                else
                {
                    param = new ParametersWithIV(param, rc5Param.getIV());
                }
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (params instanceof FPEParameterSpec)        {
            FPEParameterSpec spec = (FPEParameterSpec)params;

            param = new FPEParameters((KeyParameter)param, spec.getRadixConverter(), spec.getTweak(), spec.isUsingInverseFunction());
        }
    else if (GcmSpecUtil.isGcmSpec(params))        {
            if (!isAEADModeName(modeName) && !(cipher instanceof AEADGenericBlockCipher))
            {
                throw new InvalidAlgorithmParameterException("GCMParameterSpec can only be used with AEAD modes.");
            }

            final KeyParameter keyParam;
            if (param instanceof ParametersWithIV)
            {
                keyParam = (KeyParameter)((ParametersWithIV)param).getParameters();
            }
            else
            {
                keyParam = (KeyParameter)param;
            }

            param = aeadParams = GcmSpecUtil.extractAeadParameters(keyParam, params);
        }
    else if (params != null && !(params instanceof PBEParameterSpec))        {
            throw new InvalidAlgorithmParameterException("unknown parameter type.");
        }
    if ((ivLength != 0) && !(param instanceof ParametersWithIV) && !(param instanceof AEADParameters))        {
            SecureRandom ivRandom = random;

            if (ivRandom == null)
            {
                ivRandom = CryptoServicesRegistrar.getSecureRandom();
            }

            if ((opmode == Cipher.ENCRYPT_MODE) || (opmode == Cipher.WRAP_MODE))
            {
                byte[] iv = new byte[ivLength];

                ivRandom.nextBytes(iv);
                param = new ParametersWithIV(param, iv);
                ivParam = (ParametersWithIV)param;
            }
            else if (cipher.getUnderlyingCipher().getAlgorithmName().indexOf("PGPCFB") < 0)
            {
                throw new InvalidAlgorithmParameterException("no IV set when one expected") {
        ;
            }
    }
    if (random != null && padded)        {
            param = new ParametersWithRandom(param, random) {
    }
    try        {
            switch (opmode)
            {
            case Cipher.ENCRYPT_MODE:
            case Cipher.WRAP_MODE:
                cipher.init(true, param);
                break;
            case Cipher.DECRYPT_MODE:
            case Cipher.UNWRAP_MODE:
                cipher.init(false, param);
                break;
            default:
                throw new InvalidParameterException("unknown opmode " + opmode + " passed");
            }

            if (cipher instanceof AEADGenericBlockCipher && aeadParams == null)
            {
                AEADCipher aeadCipher = ((AEADGenericBlockCipher)cipher).cipher;

                aeadParams = new AEADParameters((KeyParameter)ivParam.getParameters(), aeadCipher.getMac().length * 8, ivParam.getIV());
            }
        }
    catch (IllegalArgumentException e)        {
            throw new InvalidAlgorithmParameterException(e.getMessage());
        }
    catch (Exception e)        {
            throw new InvalidKeyOrParametersException(e.getMessage(), e);
        }
    }

    public func adjustParameters(params: AlgorithmParameterSpec, param: CipherParameters): CipherParameters {
    var key: CipherParameters
    if (param instanceof ParametersWithIV)        {
            key = ((ParametersWithIV)param).getParameters();
            if (params instanceof IvParameterSpec)
            {
                IvParameterSpec iv = (IvParameterSpec)params;

                ivParam = new ParametersWithIV(key, iv.getIV());
                param = ivParam;
            }
            else if (params instanceof GOST28147ParameterSpec)
            {
                // need to pick up IV and SBox.
                GOST28147ParameterSpec gost28147Param = (GOST28147ParameterSpec)params;

                param = new ParametersWithSBox(param, gost28147Param.getSBox());

                if (gost28147Param.getIV() != null && ivLength != 0)
                {
                    ivParam = new ParametersWithIV(key, gost28147Param.getIV()) {
        ;
                    param = ivParam;
                }
            }
    }
    else        {
            if (params instanceof IvParameterSpec)
            {
                IvParameterSpec iv = (IvParameterSpec)params;

                ivParam = new ParametersWithIV(param, iv.getIV());
                param = ivParam;
            }
            else if (params instanceof GOST28147ParameterSpec)
            {
                // need to pick up IV and SBox.
                GOST28147ParameterSpec gost28147Param = (GOST28147ParameterSpec)params;

                param = new ParametersWithSBox(param, gost28147Param.getSBox());

                if (gost28147Param.getIV() != null && ivLength != 0)
                {
                    param = new ParametersWithIV(param, gost28147Param.getIV());
                }
            }
        }
    return param
    }

    public func engineUpdateAAD(input: Array<Int8>, offset: Int64, length: Int64) {
    cipher.updateAAD(input, offset, length)
    }

    public func engineUpdate(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    let length: Int64 = cipher.getUpdateOutputSize(inputLen)
    if (length > 0)        {
            byte[] out = new byte[length];

            int len = cipher.processBytes(input, inputOffset, inputLen, out, 0);

            if (len == 0)
            {
                return null;
            }
            else if (len != out.size)
            {
                byte[] tmp = new byte[len];

                System.arraycopy(out, 0, tmp, 0, len) {
        ;

                return tmp;
            }

            return out
    }
    cipher.processBytes(input, inputOffset, inputLen, null, 0)
    return null
    }

    public func engineDoFinal(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    let len: Int64 = 0
    let tmp: Array<Int8> = Array<Int8>(engineGetOutputSize(inputLen))
    if (inputLen != 0)        {
            len = cipher.processBytes(input, inputOffset, inputLen, tmp, 0) {
    }
    try        {
            len += cipher.doFinal(tmp, len);
        }
    catch (DataLengthException e)        {
            throw new IllegalBlockSizeException(e.getMessage());
        }
    if (len == tmp.size) {
        return tmp
    }
    if (len > tmp.size)        {
            throw new IllegalBlockSizeException("internal buffer overflow") {
    }
    let out: Array<Int8> = Array<Int8>(len)
    Array::copyOf(tmp,  len)
    return out
    }

    public func isAEADModeName(modeName: String): Bool {
    return "CCM".equals(modeName) || "EAX".equals(modeName) || "GCM".equals(modeName) || "GCM-SIV".equals(modeName) || "OCB".equals(modeName)
    }

    static public func init(forEncryption: Bool, params: CipherParameters) {
    private BufferedBlockCipher cipher
    BufferedGenericBlockCipher(BufferedBlockCipher cipher)        {
            this.cipher = cipher;
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher)        {
            this(cipher, new PKCS7Padding());
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher, BlockCipherPadding padding)        {
            this.cipher = new PaddedBufferedBlockCipher(cipher, padding);
        }
    public void init(boolean forEncryption, CipherParameters params)            throws IllegalArgumentException        {
            cipher.init(forEncryption, params);
        }
    public boolean wrapOnNoPadding()        {
            return !(cipher instanceof CTSBlockCipher);
        }
    public String getAlgorithmName()        {
            return cipher.getUnderlyingCipher().getAlgorithmName();
        }
    public org.bouncycastle.crypto.BlockCipher getUnderlyingCipher()        {
            return cipher.getUnderlyingCipher();
        }
    public int getOutputSize(int len)        {
            return cipher.getOutputSize(len);
        }
    public int getUpdateOutputSize(int len)        {
            return cipher.getUpdateOutputSize(len);
        }
    public void updateAAD(byte[] input, int offset, int length)        {
            throw new UnsupportedOperationException("AAD is not supported in the current mode.");
        }
    public int processByte(byte in, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processByte(in, out, outOff);
        }
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processBytes(in, inOff, len, out, outOff);
        }
    public int doFinal(byte[] out, int outOff)            throws IllegalStateException, BadPaddingException        {
            try
            {
                return cipher.doFinal(out, outOff);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadPaddingException(e.getMessage());
            }
        }
    }

    static public func wrapOnNoPadding(): Bool {
    private BufferedBlockCipher cipher
    BufferedGenericBlockCipher(BufferedBlockCipher cipher)        {
            this.cipher = cipher;
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher)        {
            this(cipher, new PKCS7Padding());
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher, BlockCipherPadding padding)        {
            this.cipher = new PaddedBufferedBlockCipher(cipher, padding);
        }
    public void init(boolean forEncryption, CipherParameters params)            throws IllegalArgumentException        {
            cipher.init(forEncryption, params);
        }
    public boolean wrapOnNoPadding()        {
            return !(cipher instanceof CTSBlockCipher);
        }
    public String getAlgorithmName()        {
            return cipher.getUnderlyingCipher().getAlgorithmName();
        }
    public org.bouncycastle.crypto.BlockCipher getUnderlyingCipher()        {
            return cipher.getUnderlyingCipher();
        }
    public int getOutputSize(int len)        {
            return cipher.getOutputSize(len);
        }
    public int getUpdateOutputSize(int len)        {
            return cipher.getUpdateOutputSize(len);
        }
    public void updateAAD(byte[] input, int offset, int length)        {
            throw new UnsupportedOperationException("AAD is not supported in the current mode.");
        }
    public int processByte(byte in, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processByte(in, out, outOff);
        }
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processBytes(in, inOff, len, out, outOff);
        }
    public int doFinal(byte[] out, int outOff)            throws IllegalStateException, BadPaddingException        {
            try
            {
                return cipher.doFinal(out, outOff);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadPaddingException(e.getMessage());
            }
        }
    }

    static public func getAlgorithmName(): String {
    private BufferedBlockCipher cipher
    BufferedGenericBlockCipher(BufferedBlockCipher cipher)        {
            this.cipher = cipher;
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher)        {
            this(cipher, new PKCS7Padding());
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher, BlockCipherPadding padding)        {
            this.cipher = new PaddedBufferedBlockCipher(cipher, padding);
        }
    public void init(boolean forEncryption, CipherParameters params)            throws IllegalArgumentException        {
            cipher.init(forEncryption, params);
        }
    public boolean wrapOnNoPadding()        {
            return !(cipher instanceof CTSBlockCipher);
        }
    public String getAlgorithmName()        {
            return cipher.getUnderlyingCipher().getAlgorithmName();
        }
    public org.bouncycastle.crypto.BlockCipher getUnderlyingCipher()        {
            return cipher.getUnderlyingCipher();
        }
    public int getOutputSize(int len)        {
            return cipher.getOutputSize(len);
        }
    public int getUpdateOutputSize(int len)        {
            return cipher.getUpdateOutputSize(len);
        }
    public void updateAAD(byte[] input, int offset, int length)        {
            throw new UnsupportedOperationException("AAD is not supported in the current mode.");
        }
    public int processByte(byte in, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processByte(in, out, outOff);
        }
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processBytes(in, inOff, len, out, outOff);
        }
    public int doFinal(byte[] out, int outOff)            throws IllegalStateException, BadPaddingException        {
            try
            {
                return cipher.doFinal(out, outOff);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadPaddingException(e.getMessage());
            }
        }
    }

    static public func getOutputSize(len: Int64): Int64 {
    private BufferedBlockCipher cipher
    BufferedGenericBlockCipher(BufferedBlockCipher cipher)        {
            this.cipher = cipher;
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher)        {
            this(cipher, new PKCS7Padding());
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher, BlockCipherPadding padding)        {
            this.cipher = new PaddedBufferedBlockCipher(cipher, padding);
        }
    public void init(boolean forEncryption, CipherParameters params)            throws IllegalArgumentException        {
            cipher.init(forEncryption, params);
        }
    public boolean wrapOnNoPadding()        {
            return !(cipher instanceof CTSBlockCipher);
        }
    public String getAlgorithmName()        {
            return cipher.getUnderlyingCipher().getAlgorithmName();
        }
    public org.bouncycastle.crypto.BlockCipher getUnderlyingCipher()        {
            return cipher.getUnderlyingCipher();
        }
    public int getOutputSize(int len)        {
            return cipher.getOutputSize(len);
        }
    public int getUpdateOutputSize(int len)        {
            return cipher.getUpdateOutputSize(len);
        }
    public void updateAAD(byte[] input, int offset, int length)        {
            throw new UnsupportedOperationException("AAD is not supported in the current mode.");
        }
    public int processByte(byte in, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processByte(in, out, outOff);
        }
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processBytes(in, inOff, len, out, outOff);
        }
    public int doFinal(byte[] out, int outOff)            throws IllegalStateException, BadPaddingException        {
            try
            {
                return cipher.doFinal(out, outOff);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadPaddingException(e.getMessage());
            }
        }
    }

    static public func getUpdateOutputSize(len: Int64): Int64 {
    private BufferedBlockCipher cipher
    BufferedGenericBlockCipher(BufferedBlockCipher cipher)        {
            this.cipher = cipher;
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher)        {
            this(cipher, new PKCS7Padding());
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher, BlockCipherPadding padding)        {
            this.cipher = new PaddedBufferedBlockCipher(cipher, padding);
        }
    public void init(boolean forEncryption, CipherParameters params)            throws IllegalArgumentException        {
            cipher.init(forEncryption, params);
        }
    public boolean wrapOnNoPadding()        {
            return !(cipher instanceof CTSBlockCipher);
        }
    public String getAlgorithmName()        {
            return cipher.getUnderlyingCipher().getAlgorithmName();
        }
    public org.bouncycastle.crypto.BlockCipher getUnderlyingCipher()        {
            return cipher.getUnderlyingCipher();
        }
    public int getOutputSize(int len)        {
            return cipher.getOutputSize(len);
        }
    public int getUpdateOutputSize(int len)        {
            return cipher.getUpdateOutputSize(len);
        }
    public void updateAAD(byte[] input, int offset, int length)        {
            throw new UnsupportedOperationException("AAD is not supported in the current mode.");
        }
    public int processByte(byte in, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processByte(in, out, outOff);
        }
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processBytes(in, inOff, len, out, outOff);
        }
    public int doFinal(byte[] out, int outOff)            throws IllegalStateException, BadPaddingException        {
            try
            {
                return cipher.doFinal(out, outOff);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadPaddingException(e.getMessage());
            }
        }
    }

    static public func updateAAD(input: Array<Int8>, offset: Int64, length: Int64) {
    private BufferedBlockCipher cipher
    BufferedGenericBlockCipher(BufferedBlockCipher cipher)        {
            this.cipher = cipher;
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher)        {
            this(cipher, new PKCS7Padding());
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher, BlockCipherPadding padding)        {
            this.cipher = new PaddedBufferedBlockCipher(cipher, padding);
        }
    public void init(boolean forEncryption, CipherParameters params)            throws IllegalArgumentException        {
            cipher.init(forEncryption, params);
        }
    public boolean wrapOnNoPadding()        {
            return !(cipher instanceof CTSBlockCipher);
        }
    public String getAlgorithmName()        {
            return cipher.getUnderlyingCipher().getAlgorithmName();
        }
    public org.bouncycastle.crypto.BlockCipher getUnderlyingCipher()        {
            return cipher.getUnderlyingCipher();
        }
    public int getOutputSize(int len)        {
            return cipher.getOutputSize(len);
        }
    public int getUpdateOutputSize(int len)        {
            return cipher.getUpdateOutputSize(len);
        }
    public void updateAAD(byte[] input, int offset, int length)        {
            throw new UnsupportedOperationException("AAD is not supported in the current mode.");
        }
    public int processByte(byte in, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processByte(in, out, outOff);
        }
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processBytes(in, inOff, len, out, outOff);
        }
    public int doFinal(byte[] out, int outOff)            throws IllegalStateException, BadPaddingException        {
            try
            {
                return cipher.doFinal(out, outOff);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadPaddingException(e.getMessage());
            }
        }
    }

    static public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    private BufferedBlockCipher cipher
    BufferedGenericBlockCipher(BufferedBlockCipher cipher)        {
            this.cipher = cipher;
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher)        {
            this(cipher, new PKCS7Padding());
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher, BlockCipherPadding padding)        {
            this.cipher = new PaddedBufferedBlockCipher(cipher, padding);
        }
    public void init(boolean forEncryption, CipherParameters params)            throws IllegalArgumentException        {
            cipher.init(forEncryption, params);
        }
    public boolean wrapOnNoPadding()        {
            return !(cipher instanceof CTSBlockCipher);
        }
    public String getAlgorithmName()        {
            return cipher.getUnderlyingCipher().getAlgorithmName();
        }
    public org.bouncycastle.crypto.BlockCipher getUnderlyingCipher()        {
            return cipher.getUnderlyingCipher();
        }
    public int getOutputSize(int len)        {
            return cipher.getOutputSize(len);
        }
    public int getUpdateOutputSize(int len)        {
            return cipher.getUpdateOutputSize(len);
        }
    public void updateAAD(byte[] input, int offset, int length)        {
            throw new UnsupportedOperationException("AAD is not supported in the current mode.");
        }
    public int processByte(byte in, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processByte(in, out, outOff);
        }
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processBytes(in, inOff, len, out, outOff);
        }
    public int doFinal(byte[] out, int outOff)            throws IllegalStateException, BadPaddingException        {
            try
            {
                return cipher.doFinal(out, outOff);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadPaddingException(e.getMessage());
            }
        }
    }

    static public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    private BufferedBlockCipher cipher
    BufferedGenericBlockCipher(BufferedBlockCipher cipher)        {
            this.cipher = cipher;
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher)        {
            this(cipher, new PKCS7Padding());
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher, BlockCipherPadding padding)        {
            this.cipher = new PaddedBufferedBlockCipher(cipher, padding);
        }
    public void init(boolean forEncryption, CipherParameters params)            throws IllegalArgumentException        {
            cipher.init(forEncryption, params);
        }
    public boolean wrapOnNoPadding()        {
            return !(cipher instanceof CTSBlockCipher);
        }
    public String getAlgorithmName()        {
            return cipher.getUnderlyingCipher().getAlgorithmName();
        }
    public org.bouncycastle.crypto.BlockCipher getUnderlyingCipher()        {
            return cipher.getUnderlyingCipher();
        }
    public int getOutputSize(int len)        {
            return cipher.getOutputSize(len);
        }
    public int getUpdateOutputSize(int len)        {
            return cipher.getUpdateOutputSize(len);
        }
    public void updateAAD(byte[] input, int offset, int length)        {
            throw new UnsupportedOperationException("AAD is not supported in the current mode.");
        }
    public int processByte(byte in, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processByte(in, out, outOff);
        }
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processBytes(in, inOff, len, out, outOff);
        }
    public int doFinal(byte[] out, int outOff)            throws IllegalStateException, BadPaddingException        {
            try
            {
                return cipher.doFinal(out, outOff);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadPaddingException(e.getMessage());
            }
        }
    }

    static public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    private BufferedBlockCipher cipher
    BufferedGenericBlockCipher(BufferedBlockCipher cipher)        {
            this.cipher = cipher;
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher)        {
            this(cipher, new PKCS7Padding());
        }
    BufferedGenericBlockCipher(org.bouncycastle.crypto.BlockCipher cipher, BlockCipherPadding padding)        {
            this.cipher = new PaddedBufferedBlockCipher(cipher, padding);
        }
    public void init(boolean forEncryption, CipherParameters params)            throws IllegalArgumentException        {
            cipher.init(forEncryption, params);
        }
    public boolean wrapOnNoPadding()        {
            return !(cipher instanceof CTSBlockCipher);
        }
    public String getAlgorithmName()        {
            return cipher.getUnderlyingCipher().getAlgorithmName();
        }
    public org.bouncycastle.crypto.BlockCipher getUnderlyingCipher()        {
            return cipher.getUnderlyingCipher();
        }
    public int getOutputSize(int len)        {
            return cipher.getOutputSize(len);
        }
    public int getUpdateOutputSize(int len)        {
            return cipher.getUpdateOutputSize(len);
        }
    public void updateAAD(byte[] input, int offset, int length)        {
            throw new UnsupportedOperationException("AAD is not supported in the current mode.");
        }
    public int processByte(byte in, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processByte(in, out, outOff);
        }
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)            throws DataLengthException        {
            return cipher.processBytes(in, inOff, len, out, outOff);
        }
    public int doFinal(byte[] out, int outOff)            throws IllegalStateException, BadPaddingException        {
            try
            {
                return cipher.doFinal(out, outOff);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadPaddingException(e.getMessage());
            }
        }
    }

    static public func findExceptionConstructor(clazz: Type): Constructor {
    try            {
                return clazz.getConstructor(new Class[]{String.class});
            }
    catch (Exception e)            {
                return null;
            }
    }

}