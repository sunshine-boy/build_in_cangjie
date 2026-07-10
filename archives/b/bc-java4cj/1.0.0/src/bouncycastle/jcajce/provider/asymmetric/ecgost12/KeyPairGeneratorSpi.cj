// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost12.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost12

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECGOST3410Parameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::jcajce::spec::GOST3410ParameterSpec
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use bouncycastle::jce::spec::ECNamedCurveSpec
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math
use std::security

class KeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    if (ecParams != null)        {
            try
            {
                initialize((ECGenParameterSpec)ecParams, random);
            }
            catch (InvalidAlgorithmParameterException e)
            {
                throw new InvalidParameterException("key size not configurable.") {
        ;
            }
    }
    else        {
            throw new InvalidParameterException("unknown key size.");
        }
    }

    public func init(gostParams: GOST3410ParameterSpec, random: SecureRandom) {
    let ecP: X9ECParameters = ECGOST3410NamedCurves.getByOIDX9(gostParams.getPublicKeyParamSet())
    if (ecP == null)        {
            throw new InvalidAlgorithmParameterException("unknown curve: " + gostParams.getPublicKeyParamSet()) {
    }
    this.ecParams = new ECNamedCurveSpec(            ECGOST3410NamedCurves.getName(gostParams.getPublicKeyParamSet()),            ecP.getCurve(),            ecP.getG(),            ecP.getN(),            ecP.getH(),            ecP.getSeed())
    // An ECGOST3410-2012 key must use a GOST R 34.11-2012 digest. The GOST3410ParameterSpec(String)
    // constructor defaults the (256-bit) GOST R 34.10-2001 curves to the legacy GOST R 34.11-94 digest
    // OID, which is incorrect for a 2012 key - those curves are valid for GOST-2012-256, so remap the
    // 94 digest to id-tc26-gost3411-12-256 here (github #611).
    c(String)4 digestemap theb #611).        ASN1ObjectIdentifier digestParamSet = gostParams.getDigestParamSet();        if (CryptoProObjectIdentifiers.gostR3411_94_CryptoProParamSet == digestParamSet)        {
            digestParamSet = RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256;
        }
    param = new ECKeyGenerationParameters(            new ECGOST3410Parameters(                new ECNamedDomainParameters(gostParams.getPublicKeyParamSet(), ecP),                gostParams.getPublicKeyParamSet(), digestParamSet, gostParams.getEncryptionParamSet()), random);        engine.init(param);        initialised = true
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            throw new IllegalStateException("EC Key Pair Generator not initialised") {
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: ECPublicKeyParameters = (pair.getPublic() as ECPublicKeyParameters)
    let priv: ECPrivateKeyParameters = (pair.getPrivate() as ECPrivateKeyParameters)
    if (ecParams instanceof ECParameterSpec)        {
            ECParameterSpec p = (ECParameterSpec)ecParams;

            BCECGOST3410_2012PublicKey pubKey = new BCECGOST3410_2012PublicKey(algorithm, pub, p);
            return new KeyPair(pubKey,
                new BCECGOST3410_2012PrivateKey(algorithm, priv, pubKey, p)) {
    }
    else if (ecParams == null)        {
            return new KeyPair(new BCECGOST3410_2012PublicKey(algorithm, pub),
                new BCECGOST3410_2012PrivateKey(algorithm, priv));
        }
    else        {
            java.security.spec.ECParameterSpec p = (java.security.spec.ECParameterSpec)ecParams;

            BCECGOST3410_2012PublicKey pubKey = new BCECGOST3410_2012PublicKey(algorithm, pub, p);

            return new KeyPair(pubKey, new BCECGOST3410_2012PrivateKey(algorithm, priv, pubKey, p));
        }
    }

}