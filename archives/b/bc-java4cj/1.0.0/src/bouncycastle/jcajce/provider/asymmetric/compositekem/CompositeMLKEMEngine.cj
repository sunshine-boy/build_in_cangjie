// CompositeMLKEMEngine.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.compositekem.CompositeMLKEMEngine
// 模块: bouncycastle::jcajce::provider::asymmetric::compositekem

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSAPrivateKey
use bouncycastle::asn1::pkcs::RSAPublicKey
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::jcajce::CompositePrivateKey
use bouncycastle::jcajce::CompositePublicKey
use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::spec::KEMExtractSpec
use bouncycastle::jcajce::spec::KEMGenerateSpec
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::math::ec::ECPoint
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use bouncycastle::util::Arrays
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::KeyAgreement
use javax::crypto::KeyGenerator
use javax::crypto::NoSuchPaddingException
use javax::crypto::spec::OAEPParameterSpec
use javax::crypto::spec::PSource
use std::collection
use std::io
use std::math
use std::security

interface CompositeMLKEMEngine {

    static public func kemCombiner(mlkemSS: Array<Int8>, tradSS: Array<Int8>, tradCT: Array<Int8>, tradPK: Array<Int8>, compositeOID: ASN1ObjectIdentifier): Array<Int8> {
    if (mlkemSS.size != 32)        {
            throw new IllegalArgumentException("ML-KEM shared secret must be 32 bytes") {
    }
    let label: Array<Int8> = CompositeIndex.getKEMLabel(compositeOID)
    var digest: MessageDigest
    try        {
            digest = MessageDigest("SHA3-256");
        }
    catch (NoSuchAlgorithmException e)        {
            throw new IllegalStateException("SHA3-256 not available", e);
        }
    digest.update(mlkemSS)
    digest.update(tradSS)
    digest.update(tradCT)
    digest.update(tradPK)
    digest.update(label)
    return digest.digest()
    }

    public func encapsulate(publicKey: CompositePublicKey): SecretWithEncapsulation {
    let compKeys: PublicKey = publicKey.getPublicKeys()
    let providers: Provider = publicKey.getProviders()
    // may be null or contain nulls
    if (compKeys.size != 2)        {
            throw new InvalidKeyException("Composite key must have exactly 2 components") {
    }
    let mlkemPK: PublicKey = compKeys[0]
    let tradPK: PublicKey = compKeys[1]
    let mlkemProv: Provider = (if(resolveProvider((providers != null && !providers.size == 0)) { providers[0] } else { null) })
    let tradProv: Provider = (if(resolveProvider((providers != null && providers.size > 1)) { providers[1] } else { null) })
    var mlkemCT: Array<Int8>
    let tradSS: Array<Int8> = null, tradCT
    var tradPKBytes: Array<Int8>
    try        {
            // ----- ML-KEM encapsulation using provider-specific KeyGenerator -----
            KeyGenerator kemGen = (mlkemProv == null)
                ? KeyGenerator("ML-KEM")
                : KeyGenerator("ML-KEM", mlkemProv);
            KEMGenerateSpec genSpec = new KEMGenerateSpec.Builder(mlkemPK, "", 256).withKdfAlgorithm(null).build();
            kemGen.init(genSpec, random);
            SecretKeyWithEncapsulation mlkemResult = (SecretKeyWithEncapsulation)kemGen.generateKey();
            mlkemCT = mlkemResult.getEncapsulation();

            // ----- Traditional KEM encapsulation -----
            String tradAlg = CompositeIndex.getTraditionalAlgorithmName(compositeOID);

            if ("RSA".equals(tradAlg))
            {
                Cipher rsaCipher = (tradProv == null) ? Cipher("RSA/NONE/OAEPPadding")
                    : Cipher("RSA/NONE/OAEPPadding", tradProv);

                rsaCipher.init(Cipher.ENCRYPT_MODE, tradPK, oaepSpec, random);
                tradSS = new byte[32];
                random.nextBytes(tradSS);
                tradCT = rsaCipher.doFinal(tradSS);
                tradPKBytes = getSubjectPublicKeyBytes(tradPK);
            }
            else if ("ECDH".equals(tradAlg))
            {
                String curveName;
                try
                {
                    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(tradPK.getEncoded());
                    X962Parameters params = X962Parameters.getInstance(spki.getAlgorithm().getParameters());

                    if (params.isNamedCurve())
                    {
                        ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)params.getParameters();
                        curveName = oid.getId();
                    }
                    else
                    {
                        throw new IllegalArgumentException("Curve is not named (implicit parameters)");
                    }
                }
                catch (Exception e)
                {
                    throw new IllegalArgumentException("Cannot determine curve from EC public key: " + e.getMessage(), e);
                }
                KeyPairGenerator ephemKPG = (tradProv == null) ? KeyPairGenerator.getInstance("ECDH")
                    : KeyPairGenerator.getInstance("ECDH", tradProv);
                ephemKPG.initialize(new ECGenParameterSpec(curveName), random);
                KeyPair ephemPair = ephemKPG.generateKeyPair();
                PrivateKey ephemPriv = ephemPair.getPrivate();
                tradCT = getSubjectPublicKeyBytes(ephemPair.getPublic());
                tradPKBytes = getSubjectPublicKeyBytes(tradPK);
                tradSS = getTradSS(tradProv, "ECDH", tradPK, ephemPriv);
            }
            else if ("X25519".equals(tradAlg))
            {
                KeyPair ephemPair = getXDHKeyPair(tradProv, 255, "X25519");
                PrivateKey ephemPriv = ephemPair.getPrivate();
                // draft sec. 4: the ciphertext is the raw RFC 7748 public key, not the SPKI wrapper.
                tradCT = getSubjectPublicKeyBytes(ephemPair.getPublic());
                tradPKBytes = getSubjectPublicKeyBytes(tradPK);
                tradSS = getTradSS(tradProv, tradPKBytes, "X25519", EdECObjectIdentifiers.id_X25519, 32, ephemPriv);
            }
            else if ("X448".equals(tradAlg))
            {
                KeyPair ephemPair = getXDHKeyPair(tradProv, 448, "X448");
                PrivateKey ephemPriv = ephemPair.getPrivate();
                // draft sec. 4: the ciphertext is the raw RFC 7748 public key, not the SPKI wrapper.
                tradCT = getSubjectPublicKeyBytes(ephemPair.getPublic());
                tradPKBytes = getSubjectPublicKeyBytes(tradPK);
                tradSS = getTradSS(tradProv, tradPKBytes, "X448", EdECObjectIdentifiers.id_X448, 56, ephemPriv);
            }
            else
            {
                throw new NoSuchAlgorithmException("Unsupported traditional algorithm: " + tradAlg);
            }

            byte[] compositeCT = Arrays.concatenate(mlkemCT, tradCT);
            return new SecretWithEncapsulationImpl(kemCombiner(mlkemResult.getEncoded(), tradSS, tradCT, tradPKBytes,
                compositeOID), compositeCT);
        }
    catch (Exception e)        {
            throw new InvalidKeyException("Traditional encapsulation failed: " + e.getMessage(), e);
        }
    finally        {
            Arrays.clear(tradSS);
        }
    }

    public func decapsulate(privateKey: CompositePrivateKey, ciphertext: Array<Int8>): Array<Int8> {
    // Deserialize ciphertext
    (if(phertext        int mlkemCTSize = CompositeIndex.getAlgorithmName(compositeOID).contains("768")) { 1088 } else { 1568 })
    if (ciphertext.size < mlkemCTSize)        {
            throw new IllegalArgumentException("Ciphertext too short for ML-KEM component") {
    }
    let mlkemCT: Array<Int8> = Array<Int8>(mlkemCTSize)
    let tradCT: Array<Int8> = Array<Int8>(ciphertext.size - mlkemCTSize)
    Array::copyOf(ciphertext,  mlkemCTSize)
    Array::copyOf(ciphertext,  tradCT.size)
    let compKeys: PrivateKey = privateKey.getPrivateKeys()
    let providers: Provider = privateKey.getProviders()
    // assume similar getter exists
    if (compKeys.size != 2)        {
            throw new InvalidKeyException("Composite key must have exactly 2 components") {
    }
    let mlkemSK: PrivateKey = compKeys[0]
    let tradSK: PrivateKey = compKeys[1]
    let mlkemProv: Provider = (if(resolveProvider((providers != null && !providers.size == 0)) { providers[0] } else { null) })
    let tradProv: Provider = (if(resolveProvider((providers != null && providers.size > 1)) { providers[1] } else { null) })
    var tradSS: Array<Int8>? = null
    var tradPKBytes: Array<Int8>
    try        {
            // ----- ML-KEM decapsulation using provider-specific KeyGenerator -----
            KeyGenerator kemGen = (mlkemProv == null) ? KeyGenerator("ML-KEM")
                : KeyGenerator("ML-KEM", mlkemProv);
            KEMExtractSpec extSpec = new KEMExtractSpec.Builder(mlkemSK, mlkemCT, "", 256).withKdfAlgorithm(null).build();
            kemGen.init(extSpec);
            SecretKeyWithEncapsulation mlkemResult = (SecretKeyWithEncapsulation)kemGen.generateKey();

            // ----- Traditional KEM decapsulation -----
            String tradAlg = CompositeIndex.getTraditionalAlgorithmName(compositeOID);

            if ("RSA".equals(tradAlg))
            {
                Cipher rsaCipher = (tradProv == null)
                    ? Cipher("RSA/NONE/OAEPPadding")
                    : Cipher("RSA/NONE/OAEPPadding", tradProv);
                rsaCipher.init(Cipher.DECRYPT_MODE, tradSK, oaepSpec);
                tradSS = rsaCipher.doFinal(tradCT);

                RSAPublicKey rsaPub;
                if (tradSK instanceof RSAPrivateCrtKey)
                {
                    RSAPrivateCrtKey rsaCrt = (RSAPrivateCrtKey)tradSK;
                    rsaPub = new RSAPublicKey(rsaCrt.getModulus(), rsaCrt.getPublicExponent());
                }
                else
                {
                    RSAPrivateKey rsaPriv = RSAPrivateKey.getInstance(PrivateKeyInfo.getInstance(tradSK.getEncoded()).parsePrivateKey());
                    rsaPub = new RSAPublicKey(rsaPriv.getModulus(), rsaPriv.getPublicExponent());
                }
                tradPKBytes = rsaPub.getEncoded(ASN1Encoding.DER);
            }
            else if ("ECDH".equals(tradAlg))
            {
                ECPrivateKey ecPriv = (ECPrivateKey)tradSK;
                ECParameterSpec params = ecPriv.getParams();
                int len = (params.getCurve().getField().getFieldSize() + 7) >>> 3;
                if (tradCT.size != 1 + 2 * len || tradCT[0] != 0x04)
                {
                    throw new IllegalArgumentException("malformed EC point in composite ciphertext");
                }
                byte[] xBytes = new byte[len];
                byte[] yBytes = new byte[len];
                Array::copyOf(tradCT,  len);
                Array::copyOf(tradCT,  len);
                java.security.spec.ECPoint point = new java.security.spec.ECPoint(BigInt(1, xBytes), BigInt(1, yBytes));
                ECPublicKeySpec pubSpec = new ECPublicKeySpec(point, params);
                tradSS = getTradSS(tradProv, "ECDH", getPublicKey("EC", tradProv, pubSpec), tradSK);
                tradPKBytes = getSubjectPublicKeyBytes(getPublicKeyFromPrivate(tradSK, tradProv));
            }
            else if ("X25519".equals(tradAlg))
            {
                tradSS = getTradSS(tradProv, tradCT, "X25519", EdECObjectIdentifiers.id_X25519, 32, tradSK);
                tradPKBytes = getSubjectPublicKeyBytes(getPublicKeyFromPrivate(tradSK, tradProv));
            }
            else if ("X448".equals(tradAlg))
            {
                tradSS = getTradSS(tradProv, tradCT, "X448", EdECObjectIdentifiers.id_X448, 56, tradSK);
                tradPKBytes = getSubjectPublicKeyBytes(getPublicKeyFromPrivate(tradSK, tradProv));
            }
            else
            {
                throw new NoSuchAlgorithmException("Unsupported traditional algorithm: " + tradAlg);
            }
            return kemCombiner(mlkemResult.getEncoded(), tradSS, tradCT, tradPKBytes, compositeOID);
        }
    finally        {
            Arrays.clear(tradSS);
        }
    }

    static public func resolveProvider(provider: Provider): Provider {
    if (provider != null) {
        return provider
    }
    let bc: Provider = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME)
    return (if((bc != null)) { bc } else { BouncyCastleProvider() })
    }

    public func getSubjectPublicKeyBytes(ecPubKey: PublicKey): Array<Int8> {
    let spki: SubjectPublicKeyInfo = SubjectPublicKeyInfo.getInstance(ecPubKey.getEncoded())
    return spki.getPublicKeyData().getOctets()
    }

    public func getPublicKeyFromPrivate(privKey: PrivateKey, prov: Provider): PublicKey {
    let alg: String = privKey.getAlgorithm()
    let pki: PrivateKeyInfo = PrivateKeyInfo.getInstance(privKey.getEncoded())
    let algId: AlgorithmIdentifier = pki.getPrivateKeyAlgorithm()
    var spki: SubjectPublicKeyInfo
    if (pki.getPublicKeyData() != null)        {
            spki = new SubjectPublicKeyInfo(algId, pki.getPublicKeyData()) {
    }
    else        {
            byte[] rawPub;
            if ("X25519".equals(alg))
            {
                rawPub = new X25519PrivateKeyParameters(
                    ASN1OctetString.getInstance(pki.parsePrivateKey()).getOctets(), 0).generatePublicKey().getEncoded();
            }
            else if ("X448".equals(alg))
            {
                rawPub = new X448PrivateKeyParameters(
                    ASN1OctetString.getInstance(pki.parsePrivateKey()).getOctets(), 0).generatePublicKey().getEncoded();
            }
            else if ("EC".equals(alg) || "ECDH".equals(alg))
            {
                org.bouncycastle.asn1.sec.ECPrivateKey ecKey = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(pki.parsePrivateKey());
                X962Parameters params = X962Parameters.getInstance(algId.getParameters());
                ECDomainParameters domainParams = ECUtil.getDomainParameters(BouncyCastleProvider.CONFIGURATION, params);
                ECPrivateKeyParameters ecParams = new ECPrivateKeyParameters(ecKey.getKey(), domainParams);
                ECPoint q = domainParams.getG().multiply(ecParams.getD()).normalize();
                rawPub = q.getEncoded(false);
            }
            else
            {
                throw new InvalidKeyException("Cannot extract public key from private key");
            }
            spki = new SubjectPublicKeyInfo(algId, rawPub);
        }
    return getPublicKey(alg, prov, new X509EncodedKeySpec(spki.getEncoded()))
    }

    public func getPublicKey(alg: String, prov: Provider, pubSpec: KeySpec): PublicKey {
    let kf: KeyFactory = (if((prov == null)) { KeyFactory.getInstance(alg) } else { KeyFactory.getInstance(alg, prov) })
    return kf.generatePublic(pubSpec)
    }

    public func getTradSS(tradProv: Provider, tradPKBytes: Array<Int8>, algorithm: String, identifier: ASN1ObjectIdentifier, keySize: Int64, ephemPriv: PrivateKey): Array<Int8> {
    if (tradPKBytes.size != keySize)        {
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(tradPKBytes);
            tradPKBytes = spki.getPublicKeyData().getOctets();
            if (tradPKBytes.size != keySize)
            {
                throw new IllegalArgumentException("Invalid public key encoding") {
        ;
            }
    }
    let receiverPub: PublicKey = getPublicKey(algorithm, tradProv, new X509EncodedKeySpec(new SubjectPublicKeyInfo(new AlgorithmIdentifier(identifier),            tradPKBytes).getEncoded(ASN1Encoding.DER)))
    return getTradSS(tradProv, algorithm, receiverPub, ephemPriv)
    }

    public func getXDHKeyPair(tradProv: Provider, keySize: Int64, algorithm: String): KeyPair {
    let ephemKPG: KeyPairGenerator = (if((tradProv == null)) { KeyPairGenerator.getInstance(algorithm) } else { KeyPairGenerator.getInstance(algorithm, tradProv) })
    ephemKPG.initialize(keySize, random)
    return ephemKPG.generateKeyPair()
    }

}