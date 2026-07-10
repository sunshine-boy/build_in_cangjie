// GOST28147.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.GOST28147
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::GOST28147Parameters
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::CryptoProWrapEngine
use bouncycastle::crypto::engines::GOST28147Engine
use bouncycastle::crypto::engines::GOST28147WrapEngine
use bouncycastle::crypto::macs::GOST28147Mac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::GCFBBlockCipher
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameterGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jcajce::provider::symmetric::util::BaseBlockCipher
use bouncycastle::jcajce::provider::symmetric::util::BaseKeyGenerator
use bouncycastle::jcajce::provider::symmetric::util::BaseMac
use bouncycastle::jcajce::provider::symmetric::util::BaseWrapCipher
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::jcajce::spec::GOST28147ParameterSpec
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use javax::crypto::spec::IvParameterSpec
use std::collection
use std::io
use std::security

class GOST28147 {

    public func engineInit(genParamSpec: AlgorithmParameterSpec, random: SecureRandom) {
    if (genParamSpec instanceof GOST28147ParameterSpec)            {
                  this.sBox = ((GOST28147ParameterSpec)genParamSpec).getSBox() {
    }
    else            {
                throw new InvalidAlgorithmParameterException("parameter spec not supported");
            }
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    if (random == null)            {
                random = CryptoServicesRegistrar.getSecureRandom() {
    }
    random.nextBytes(iv)
    var params: AlgorithmParameters
    try            {
                params = createParametersInstance("GOST28147");
                params.init(new GOST28147ParameterSpec(sBox, iv));
            }
    catch (Exception e)            {
                throw new RuntimeException(e.getMessage());
            }
    return params
    }

    public func engineGetEncoded(): Array<Int8> {
    return engineGetEncoded("ASN.1")
    }

    public func localGetEncoded(): Array<Int8> {
    return new GOST28147Parameters(iv, sBox).getEncoded()
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == IvParameterSpec.class)            {
                return new IvParameterSpec(iv) {
    }
    if (paramSpec == GOST28147ParameterSpec.class || paramSpec == AlgorithmParameterSpec.class)            {
                return new GOST28147ParameterSpec(sBox, iv) {
    }
    throw new InvalidParameterSpecException("AlgorithmParameterSpec not recognized: " + paramSpec.name)
    }

    static public func getSBoxOID(name: String): ASN1ObjectIdentifier {
    var oid: ASN1ObjectIdentifier? = null
    if (name != null)            {
                oid = (ASN1ObjectIdentifier)nameMappings[Strings.toUpperCase(name]) {
    }
    if (oid == null)            {
                throw new IllegalArgumentException("Unknown SBOX name: " + name) {
    }
    return oid
    }

    public func localInit(params: Array<Int8>) {
    let asn1Params: ASN1Primitive = ASN1Primitive.fromByteArray(params)
    if (asn1Params instanceof ASN1OctetString)            {
                this.iv = ASN1OctetString.getInstance(asn1Params).getOctets() {
    }
    else if (asn1Params instanceof ASN1Sequence)            {
                GOST28147Parameters gParams = GOST28147Parameters.getInstance(asn1Params);

                this.sBox = gParams.getEncryptionParamSet();
                this.iv = gParams.getIV();
            }
    else            {
                throw new IOException("Unable to recognize parameters");
            }
    }

    public func engineToString(): String {
    return "GOST 28147 IV Parameters"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Cipher.GOST28147", PREFIX + "$ECB")
    provider.addAlgorithm("Alg.Alias.Cipher.GOST", "GOST28147")
    provider.addAlgorithm("Alg.Alias.Cipher.GOST-28147", "GOST28147")
    provider.addAlgorithm("Cipher." + CryptoProObjectIdentifiers.gostR28147_gcfb, PREFIX + "$GCFB")
    provider.addAlgorithm("KeyGenerator.GOST28147", PREFIX + "$KeyGen")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.GOST", "GOST28147")
    provider.addAlgorithm("Alg.Alias.KeyGenerator.GOST-28147", "GOST28147")
    provider.addAlgorithm("Alg.Alias.KeyGenerator." + CryptoProObjectIdentifiers.gostR28147_gcfb, "GOST28147")
    provider.addAlgorithm("AlgorithmParameters." + "GOST28147", PREFIX + "$AlgParams")
    provider.addAlgorithm("AlgorithmParameterGenerator." + "GOST28147", PREFIX + "$AlgParamGen")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + CryptoProObjectIdentifiers.gostR28147_gcfb, "GOST28147")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator." + CryptoProObjectIdentifiers.gostR28147_gcfb, "GOST28147")
    provider.addAlgorithm("Cipher." + CryptoProObjectIdentifiers.id_Gost28147_89_CryptoPro_KeyWrap, PREFIX + "$CryptoProWrap")
    provider.addAlgorithm("Cipher." + CryptoProObjectIdentifiers.id_Gost28147_89_None_KeyWrap, PREFIX + "$GostWrap")
    provider.addAlgorithm("Mac.GOST28147MAC", PREFIX + "$Mac")
    provider.addAlgorithm("Alg.Alias.Mac.GOST28147", "GOST28147MAC")
    }

}