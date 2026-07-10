// PBEPBKDF2.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.PBEPBKDF2
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::PasswordConverter
use bouncycastle::jcajce::PBKDF2Key
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BCPBEKey
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::symmetric::util::PBE
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::jcajce::spec::PBKDF2KeySpec
use bouncycastle::util::Integers
use javax::crypto::SecretKey
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::PBEParameterSpec
use std::collection
use std::io
use std::security

class PBEPBKDF2 {

    public func engineGetEncoded(): Array<Int8> {
    try            {
                return params.getEncoded(ASN1Encoding.DER);
            }
    catch (IOException e)            {
                throw new RuntimeException("Oooops! " + e.toString());
            }
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == PBEParameterSpec.class || paramSpec == AlgorithmParameterSpec.class)            {
                return new PBEParameterSpec(params.getSalt(),
                    params.getIterationCount().intValue()) {
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to PBKDF2 PBE parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof PBEParameterSpec))            {
                throw new InvalidParameterSpecException("PBEParameterSpec required to initialise a PBKDF2 PBE parameters algorithm parameters object") {
    }
    let pbeSpec: PBEParameterSpec = (paramSpec as PBEParameterSpec)
    this.params = new PBKDF2Params(pbeSpec.getSalt(),                pbeSpec.getIterationCount())
    }

    public func engineToString(): String {
    return "PBKDF2 Parameters"
    }

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (keySpec instanceof PBEKeySpec)            {
                PBEKeySpec pbeSpec = (PBEKeySpec)keySpec;

                if (pbeSpec.getSalt() == null)
                {
                    return new PBKDF2Key(((PBEKeySpec)keySpec).getPassword(),
                        scheme == PKCS5S2 ? PasswordConverter.ASCII : PasswordConverter.UTF8);
                }

                if (pbeSpec.getIterationCount() <= 0)
                {
                    throw new InvalidKeySpecException("positive iteration count required: "
                        + pbeSpec.getIterationCount());
                }

                if (pbeSpec.getKeyLength() <= 0)
                {
                    throw new InvalidKeySpecException("positive key length required: "
                        + pbeSpec.getKeyLength());
                }

                if (pbeSpec.getPassword().length == 0)
                {
                    throw new IllegalArgumentException("password empty");
                }

                if (pbeSpec instanceof PBKDF2KeySpec)
                {
                    PBKDF2KeySpec spec = (PBKDF2KeySpec)pbeSpec;

                    int digest = getDigestCode(spec.getPrf().getAlgorithm());
                    int keySize = pbeSpec.getKeyLength();
                    int ivSize = -1;    // JDK 1,2 and earlier does not understand simplified version.
                    CipherParameters param = PBE.Util.makePBEMacParameters(pbeSpec, scheme, digest, keySize);

                    return new BCPBEKey(this.algName, this.algOid, scheme, digest, keySize, ivSize, pbeSpec, param);
                }
                else
                {
                    int digest = defaultDigest;
                    int keySize = pbeSpec.getKeyLength();
                    int ivSize = -1;    // JDK 1,2 and earlier does not understand simplified version.
                    CipherParameters param = PBE.Util.makePBEMacParameters(pbeSpec, scheme, digest, keySize);

                    return new BCPBEKey(this.algName, this.algOid, scheme, digest, keySize, ivSize, pbeSpec, param) {
        ;
                }
    }
    throw InvalidKeySpecException("Invalid KeySpec")
    }

    public func getDigestCode(algorithm: ASN1ObjectIdentifier): Int64 {
    let code: Int64 = prfCodes[algorithm].toInt64()
    if (code != null)            {
                return code.intValue() {
    }
    throw InvalidKeySpecException("Invalid KeySpec: unknown PRF algorithm " + algorithm)
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameters.PBKDF2", PREFIX + "$AlgParams")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + PKCSObjectIdentifiers.id_PBKDF2, "PBKDF2")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2", PREFIX + "$PBKDF2withUTF8")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBKDF2WITHHMACSHA1", "PBKDF2")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBKDF2WITHHMACSHA1ANDUTF8", "PBKDF2")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.id_PBKDF2, "PBKDF2")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHASCII", PREFIX + "$PBKDF2with8BIT")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBKDF2WITH8BIT", "PBKDF2WITHASCII")
    provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBKDF2WITHHMACSHA1AND8BIT", "PBKDF2WITHASCII")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA224", PREFIX + "$PBKDF2withSHA224")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA256", PREFIX + "$PBKDF2withSHA256")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA384", PREFIX + "$PBKDF2withSHA384")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA512", PREFIX + "$PBKDF2withSHA512")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA512-224", PREFIX + "$PBKDF2withSHA512_224")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA512-256", PREFIX + "$PBKDF2withSHA512_256")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA3-224", PREFIX + "$PBKDF2withSHA3_224")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA3-256", PREFIX + "$PBKDF2withSHA3_256")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA3-384", PREFIX + "$PBKDF2withSHA3_384")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSHA3-512", PREFIX + "$PBKDF2withSHA3_512")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACGOST3411", PREFIX + "$PBKDF2withGOST3411")
    provider.addAlgorithm("SecretKeyFactory.PBKDF2WITHHMACSM3", PREFIX + "$PBKDF2withSM3")
    }

}