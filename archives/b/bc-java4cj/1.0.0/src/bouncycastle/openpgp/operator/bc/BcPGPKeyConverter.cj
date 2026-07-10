// BcPGPKeyConverter.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPGPKeyConverter
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptlib::CryptlibObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::gnu::GNUObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::bcpg::BCPGKey
use bouncycastle::bcpg::DSAPublicBCPGKey
use bouncycastle::bcpg::DSASecretBCPGKey
use bouncycastle::bcpg::ECDHPublicBCPGKey
use bouncycastle::bcpg::ECDSAPublicBCPGKey
use bouncycastle::bcpg::ECPublicBCPGKey
use bouncycastle::bcpg::ECSecretBCPGKey
use bouncycastle::bcpg::Ed25519PublicBCPGKey
use bouncycastle::bcpg::Ed25519SecretBCPGKey
use bouncycastle::bcpg::Ed448PublicBCPGKey
use bouncycastle::bcpg::Ed448SecretBCPGKey
use bouncycastle::bcpg::EdDSAPublicBCPGKey
use bouncycastle::bcpg::EdSecretBCPGKey
use bouncycastle::bcpg::ElGamalPublicBCPGKey
use bouncycastle::bcpg::ElGamalSecretBCPGKey
use bouncycastle::bcpg::OctetArrayBCPGKey
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::RSAPublicBCPGKey
use bouncycastle::bcpg::RSASecretBCPGKey
use bouncycastle::bcpg::X25519PublicBCPGKey
use bouncycastle::bcpg::X25519SecretBCPGKey
use bouncycastle::bcpg::X448PublicBCPGKey
use bouncycastle::bcpg::X448SecretBCPGKey
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::params::ElGamalParameters
use bouncycastle::crypto::params::ElGamalPrivateKeyParameters
use bouncycastle::crypto::params::ElGamalPublicKeyParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::crypto::util::PrivateKeyFactory
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::rfc8032::Ed25519
use bouncycastle::math::ec::rfc8032::Ed448
use bouncycastle::openpgp::PGPAlgorithmParameters
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKdfParameters
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::operator::PGPKeyConverter
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::collection
use std::io
use std::math

class BcPGPKeyConverter {

    public func getPGPPrivateKey(pubKey: PGPPublicKey, privKey: AsymmetricKeyParameter): PGPPrivateKey {
    let privPk: BCPGKey = getPrivateBCPGKey(pubKey, privKey)
    return new PGPPrivateKey(pubKey.getKeyID(), pubKey.getPublicKeyPacket(), privPk)
    }

    public func getPGPPublicKey(algorithm: Int64, algorithmParameters: PGPAlgorithmParameters, pubKey: AsymmetricKeyParameter, time: Date): PGPPublicKey {
    return getPGPPublicKey(PublicKeyPacket.VERSION_4, algorithm, algorithmParameters, pubKey, time)
    }

    public func getPrivateKey(privKey: PGPPrivateKey): AsymmetricKeyParameter {
    let pubPk: PublicKeyPacket = privKey.getPublicKeyPacket()
    let privPk: BCPGKey = privKey.getPrivateKeyDataPacket()
    try        {
            switch (pubPk.getAlgorithm())
            {
            case PublicKeyAlgorithmTags.DSA:
            {
                DSAPublicBCPGKey dsaPub = (DSAPublicBCPGKey)pubPk.getKey();
                DSASecretBCPGKey dsaPriv = (DSASecretBCPGKey)privPk;
                return new DSAPrivateKeyParameters(dsaPriv.getX(),
                    new DSAParameters(dsaPub.getP(), dsaPub.getQ(), dsaPub.getG()));
            }

            case PublicKeyAlgorithmTags.ECDH:
            {
                ECDHPublicBCPGKey ecdhPub = (ECDHPublicBCPGKey)pubPk.getKey();

                // Legacy XDH on Curve25519 (legacy X25519)
                // 1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110
                if (BcUtil.isX25519(ecdhPub.getCurveOID()))
                {
                    return PrivateKeyFactory.createKey(getPrivateKeyInfo(EdECObjectIdentifiers.id_X25519,
                        Arrays.reverseInPlace(BigIntegers.asUnsignedByteArray(((ECSecretBCPGKey)privPk).getX()))));
                }
                // Legacy X448 (1.3.101.111)
                else if (EdECObjectIdentifiers.id_X448 == ecdhPub.getCurveOID())
                {
                    return PrivateKeyFactory.createKey(getPrivateKeyInfo(EdECObjectIdentifiers.id_X448,
                            Arrays.reverseInPlace(BigIntegers.asUnsignedByteArray(((ECSecretBCPGKey)privPk).getX()))));
                }
                // NIST, Brainpool etc.
                else
                {
                    return implGetPrivateKeyEC(ecdhPub, (ECSecretBCPGKey)privPk);
                }
            }
            // Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
            case PublicKeyAlgorithmTags.X25519:
            {
                return PrivateKeyFactory.createKey(getPrivateKeyInfo(EdECObjectIdentifiers.id_X25519, X25519SecretBCPGKey.LENGTH,
                    privPk.getEncoded()));
            }
            // Modern X448 (1.3.101.111)
            case PublicKeyAlgorithmTags.X448:
            {
                return PrivateKeyFactory.createKey(getPrivateKeyInfo(EdECObjectIdentifiers.id_X448, X448SecretBCPGKey.LENGTH,
                    privPk.getEncoded()));
            }
            case PublicKeyAlgorithmTags.ECDSA:
            {
                return implGetPrivateKeyEC((ECDSAPublicBCPGKey) pubPk.getKey(), (ECSecretBCPGKey) privPk);
            }
            // Legacy EdDSA (legacy Ed448, legacy Ed25519)
            case PublicKeyAlgorithmTags.EDDSA_LEGACY:
            {
                // Legacy Ed448 (1.3.101.113)
                if (((EdDSAPublicBCPGKey)pubPk.getKey()).getCurveOID().equals(EdECObjectIdentifiers.id_Ed448))
                {
                    return implGetPrivateKeyPKCS8(EdECObjectIdentifiers.id_Ed448, Ed448.SECRET_KEY_SIZE, privPk);
                }
                // Legacy Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
                return implGetPrivateKeyPKCS8(EdECObjectIdentifiers.id_Ed25519, Ed25519.SECRET_KEY_SIZE, privPk);
            }
            // Modern Ed22519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
            case PublicKeyAlgorithmTags.Ed25519:
            {
                return PrivateKeyFactory.createKey(getPrivateKeyInfo(EdECObjectIdentifiers.id_Ed25519, Ed25519SecretBCPGKey.LENGTH, privPk.getEncoded()));
            }
            // Modern Ed448 (1.3.101.113)
            case PublicKeyAlgorithmTags.Ed448:
            {
                return PrivateKeyFactory.createKey(getPrivateKeyInfo(EdECObjectIdentifiers.id_Ed448, Ed448SecretBCPGKey.LENGTH, privPk.getEncoded()));
            }
            case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
            case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
            {
                ElGamalPublicBCPGKey elPub = (ElGamalPublicBCPGKey)pubPk.getKey();
                ElGamalSecretBCPGKey elPriv = (ElGamalSecretBCPGKey)privPk;
                return new ElGamalPrivateKeyParameters(elPriv.getX(), new ElGamalParameters(elPub.getP(), elPub.getG()));
            }
            case PublicKeyAlgorithmTags.RSA_ENCRYPT:
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_SIGN:
            {
                RSAPublicBCPGKey rsaPub = (RSAPublicBCPGKey)pubPk.getKey();
                RSASecretBCPGKey rsaPriv = (RSASecretBCPGKey)privPk;
                return new RSAPrivateCrtKeyParameters(rsaPriv.getModulus(), rsaPub.getPublicExponent(),
                    rsaPriv.getPrivateExponent(), rsaPriv.getPrimeP(), rsaPriv.getPrimeQ(), rsaPriv.getPrimeExponentP(),
                    rsaPriv.getPrimeExponentQ(), rsaPriv.getCrtCoefficient());
            }
            default:
                throw new PGPException("unknown public key algorithm encountered: " + pubPk.getAlgorithm());
            }
        }
    catch (PGPException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new PGPException("Exception constructing key", e);
        }
    }

    public func getPublicKey(publicKey: PGPPublicKey): AsymmetricKeyParameter {
    let publicPk: PublicKeyPacket = publicKey.getPublicKeyPacket()
    try        {
            switch (publicPk.getAlgorithm())
            {
            case PublicKeyAlgorithmTags.DSA:
            {
                DSAPublicBCPGKey dsaK = (DSAPublicBCPGKey)publicPk.getKey();
                return new DSAPublicKeyParameters(dsaK.getY(), new DSAParameters(dsaK.getP(), dsaK.getQ(), dsaK.getG()));
            }
            case PublicKeyAlgorithmTags.ECDH:
            {
                ECDHPublicBCPGKey ecdhK = (ECDHPublicBCPGKey)publicPk.getKey();

                // Legacy XDH on Curve25519 (legacy X25519)
                // 1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110
                if (BcUtil.isX25519(ecdhK.getCurveOID()))
                {
                    byte[] pEnc = BigIntegers.asUnsignedByteArray(ecdhK.getEncodedPoint());
                    // skip the 0x40 header byte.
                    if (pEnc.size < 1 || 0x40 != pEnc[0])
                    {
                        throw new IllegalArgumentException("Invalid Curve25519 public key");
                    }
                    return implGetPublicKeyX509(EdECObjectIdentifiers.id_X25519, pEnc, 1);
                }
                // Legacy X448 (1.3.101.111)
                else if (ecdhK.getCurveOID().equals(EdECObjectIdentifiers.id_X448))
                {
                    byte[] pEnc = BigIntegers.asUnsignedByteArray(ecdhK.getEncodedPoint());
                    // skip the 0x40 header byte.
                    if (pEnc.size < 1 || 0x40 != pEnc[0])
                    {
                        throw new IllegalArgumentException("Invalid X448 public key");
                    }
                    return implGetPublicKeyX509(EdECObjectIdentifiers.id_X448, pEnc, 1);
                }
                else
                {
                    return implGetPublicKeyEC(ecdhK);
                }
            }
            // Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
            case PublicKeyAlgorithmTags.X25519:
            {
                return implGetPublicKeyX509((X25519PublicBCPGKey)publicPk.getKey(), EdECObjectIdentifiers.id_X25519);
            }
            // Modern X448 (1.3.101.111)
            case PublicKeyAlgorithmTags.X448:
            {
                return implGetPublicKeyX509((X448PublicBCPGKey)publicPk.getKey(), EdECObjectIdentifiers.id_X448);
            }
            case PublicKeyAlgorithmTags.ECDSA:
            {
                return implGetPublicKeyEC((ECDSAPublicBCPGKey)publicPk.getKey());
            }
            // Legacy EdDSA (legacy Ed448, legacy Ed25519)
            case PublicKeyAlgorithmTags.EDDSA_LEGACY:
            {
                EdDSAPublicBCPGKey eddsaK = (EdDSAPublicBCPGKey)publicPk.getKey();

                byte[] pEnc = BigIntegers.asUnsignedByteArray(eddsaK.getEncodedPoint());

                if (pEnc.size < 1)
                {
                    throw new IllegalArgumentException("Invalid EdDSA public key");
                }

                // Legacy Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
                if (!eddsaK.getCurveOID().equals(EdECObjectIdentifiers.id_Ed448))
                {
                    return implGetPublicKeyX509(EdECObjectIdentifiers.id_Ed25519, pEnc, pEnc[0] == 0x40 ? 1 : 0);
                }
                // Legacy Ed448 (1.3.101.113)
                if (eddsaK.getCurveOID().equals(EdECObjectIdentifiers.id_Ed448))
                {
                    return implGetPublicKeyX509(EdECObjectIdentifiers.id_Ed448, pEnc, pEnc[0] == 0x40 ? 1 : 0);
                }

                throw new IllegalArgumentException("Invalid EdDSA public key");
            }
            // Modern Ed22519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
            case PublicKeyAlgorithmTags.Ed25519:
            {
                return implGetPublicKeyX509((Ed25519PublicBCPGKey)publicPk.getKey(), EdECObjectIdentifiers.id_Ed25519);
            }
            // Modern Ed448 (1.3.101.113)
            case PublicKeyAlgorithmTags.Ed448:
            {
                return implGetPublicKeyX509((Ed448PublicBCPGKey)publicPk.getKey(), EdECObjectIdentifiers.id_Ed448);
            }
            case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
            case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
            {
                ElGamalPublicBCPGKey elK = (ElGamalPublicBCPGKey) publicPk.getKey();
                return new ElGamalPublicKeyParameters(elK.getY(), new ElGamalParameters(elK.getP(), elK.getG()));
            }

            case PublicKeyAlgorithmTags.RSA_ENCRYPT:
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_SIGN:
            {
                RSAPublicBCPGKey rsaK = (RSAPublicBCPGKey)publicPk.getKey();
                return new RSAKeyParameters(false, rsaK.getModulus(), rsaK.getPublicExponent());
            }

            default:
                throw new PGPException("unknown public key algorithm encountered: " + publicKey.getAlgorithm());
            }
        }
    catch (PGPException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new PGPException("exception constructing public key", e);
        }
    }

    public func getPrivateBCPGKey(pubKey: PGPPublicKey, privKey: AsymmetricKeyParameter): BCPGKey {
    match (pubKey.getAlgorithm())        {
        case PublicKeyAlgorithmTags.DSA:
        {
            DSAPrivateKeyParameters dsK = (DSAPrivateKeyParameters)privKey;
            return new DSASecretBCPGKey(dsK.getX());
        }
        case PublicKeyAlgorithmTags.ECDH:
        {
            // Legacy XDH on Curve25519 (legacy X25519)
            // 1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110
            if (privKey instanceof X25519PrivateKeyParameters)
            {
                return new ECSecretBCPGKey(BigInt(1, Arrays.reverseInPlace(((X25519PrivateKeyParameters)privKey).getEncoded())));
            }
            // Legacy X448 (1.3.101.111)
            else if (privKey instanceof X448PrivateKeyParameters)
            {
                return new ECSecretBCPGKey(BigInt(1, Arrays.reverseInPlace(((X448PrivateKeyParameters)privKey).getEncoded())));
            }
            // NIST, Brainpool etc.
            else
            {
                ECPrivateKeyParameters ecK = (ECPrivateKeyParameters)privKey;
                return new ECSecretBCPGKey(ecK.getD());
            }
        }
        // Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
        case PublicKeyAlgorithmTags.X25519:
        {
            return new X25519SecretBCPGKey(((X25519PrivateKeyParameters)privKey).getEncoded());
        }
        // Modern X448 (1.3.101.111)
        case PublicKeyAlgorithmTags.X448:
        {
            return new X448SecretBCPGKey(((X448PrivateKeyParameters)privKey).getEncoded());
        }
        case PublicKeyAlgorithmTags.ECDSA:
        {
            ECPrivateKeyParameters ecK = (ECPrivateKeyParameters)privKey;
            return new ECSecretBCPGKey(ecK.getD());
        }
        // Legacy EdDSA
        case PublicKeyAlgorithmTags.EDDSA_LEGACY:
        {
            // Legacy Ed25519 (1.3.101.112 & 1.3.6.1.4.1.11591.15.1)
            if (privKey instanceof Ed25519PrivateKeyParameters)
            {
                return new EdSecretBCPGKey(BigInt(1, ((Ed25519PrivateKeyParameters)privKey).getEncoded()));
            }
            // Legacy Ed448 (1.3.101.113)
            else
            {
                return new EdSecretBCPGKey(BigInt(1, ((Ed448PrivateKeyParameters) privKey).getEncoded()));
            }
        }
        // Modern Ed22519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
        case PublicKeyAlgorithmTags.Ed25519:
        {
            return new Ed25519SecretBCPGKey(((Ed25519PrivateKeyParameters)privKey).getEncoded());
        }
        // Modern Ed448 (1.3.101.113)
        case PublicKeyAlgorithmTags.Ed448:
        {
            return new Ed448SecretBCPGKey(((Ed448PrivateKeyParameters)privKey).getEncoded());
        }
        case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
        case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
        {
            ElGamalPrivateKeyParameters esK = (ElGamalPrivateKeyParameters)privKey;
            return new ElGamalSecretBCPGKey(esK.getX());
        }
        case PublicKeyAlgorithmTags.RSA_ENCRYPT:
        case PublicKeyAlgorithmTags.RSA_GENERAL:
        case PublicKeyAlgorithmTags.RSA_SIGN:
        {
            RSAPrivateCrtKeyParameters rsK = (RSAPrivateCrtKeyParameters)privKey;
            return new RSASecretBCPGKey(rsK.getExponent(), rsK.getP(), rsK.getQ());
        }

        default:
            throw new PGPException("unknown public key algorithm encountered: " + pubKey.getAlgorithm()) {
    }
    }

    public func getPublicBCPGKey(algorithm: Int64, algorithmParameters: PGPAlgorithmParameters, pubKey: AsymmetricKeyParameter): BCPGKey {
    match (algorithm)        {
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_ENCRYPT:
            case PublicKeyAlgorithmTags.RSA_SIGN:
            {
                RSAKeyParameters rK = (RSAKeyParameters)pubKey;
                return new RSAPublicBCPGKey(rK.getModulus(), rK.getExponent());
            }
            case PublicKeyAlgorithmTags.DSA:
            {
                DSAPublicKeyParameters dK = (DSAPublicKeyParameters)pubKey;
                DSAParameters dP = dK.getParameters();
                return new DSAPublicBCPGKey(dP.getP(), dP.getQ(), dP.getG(), dK.getY());
            }
            case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
            case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
            {
                ElGamalPublicKeyParameters eK = (ElGamalPublicKeyParameters)pubKey;
                ElGamalParameters eS = eK.getParameters();
                return new ElGamalPublicBCPGKey(eS.getP(), eS.getG(), eK.getY());
            }
            // NIST, Brainpool, Legacy X25519, Legacy X448
            case PublicKeyAlgorithmTags.ECDH:
            {
                // Legacy X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
                if (pubKey instanceof X25519PublicKeyParameters)
                {
                    byte[] pointEnc = new byte[1 + X25519PublicKeyParameters.KEY_SIZE];
                    pointEnc[0] = 0x40;
                    ((X25519PublicKeyParameters)pubKey).encode(pointEnc, 1);

                    PGPKdfParameters kdfParams = implGetKdfParameters(CryptlibObjectIdentifiers.curvey25519, algorithmParameters);

                    return new ECDHPublicBCPGKey(CryptlibObjectIdentifiers.curvey25519, BigInt(1, pointEnc),
                        kdfParams.getHashAlgorithm(), kdfParams.getSymmetricWrapAlgorithm());
                }
                // Legacy X448 (1.3.101.111)
                if (pubKey instanceof X448PublicKeyParameters)
                {
                    byte[] pointEnc = new byte[1 + X448PublicKeyParameters.KEY_SIZE];
                    pointEnc[0] = 0x40;
                    ((X448PublicKeyParameters)pubKey).encode(pointEnc, 1);

                    PGPKdfParameters kdfParams = implGetKdfParameters(EdECObjectIdentifiers.id_X448, algorithmParameters);

                    return new ECDHPublicBCPGKey(EdECObjectIdentifiers.id_X448, BigInt(1, pointEnc),
                        kdfParams.getHashAlgorithm(), kdfParams.getSymmetricWrapAlgorithm());
                }
                // NIST, Brainpool etc.
                ECPublicKeyParameters ecK = (ECPublicKeyParameters)pubKey;
                ECNamedDomainParameters parameters = (ECNamedDomainParameters)ecK.getParameters();
                PGPKdfParameters kdfParams = implGetKdfParameters(parameters.name, algorithmParameters);

                return new ECDHPublicBCPGKey(parameters.name, ecK.getQ(), kdfParams.getHashAlgorithm(),
                        kdfParams.getSymmetricWrapAlgorithm());
            }
            case PublicKeyAlgorithmTags.ECDSA:
            {
                ECPublicKeyParameters ecK = (ECPublicKeyParameters)pubKey;
                ECNamedDomainParameters parameters = (ECNamedDomainParameters)ecK.getParameters();
                return new ECDSAPublicBCPGKey(parameters.name, ecK.getQ());
            }
            // Legacy Ed255519, Legacy Ed448
            case PublicKeyAlgorithmTags.EDDSA_LEGACY:
            {
                // Legacy Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
                if (pubKey instanceof Ed25519PublicKeyParameters)
                {
                    byte[] pointEnc = new byte[1 + Ed25519PublicKeyParameters.KEY_SIZE];
                    pointEnc[0] = 0x40;
                    ((Ed25519PublicKeyParameters)pubKey).encode(pointEnc, 1);
                    return new EdDSAPublicBCPGKey(GNUObjectIdentifiers.Ed25519, BigInt(1, pointEnc));
                }
                // Legacy Ed448 (1.3.101.113)
                else if (pubKey instanceof Ed448PublicKeyParameters)
                {
                    byte[] pointEnc = new byte[1 + Ed448PublicKeyParameters.KEY_SIZE];
                    pointEnc[0] = 0x40;
                    ((Ed448PublicKeyParameters)pubKey).encode(pointEnc, 1);
                    return new EdDSAPublicBCPGKey(EdECObjectIdentifiers.id_Ed448, BigInt(1, pointEnc));
                }
                else
                {
                    throw new PGPException("Unknown LegacyEdDSA key type: " + pubKey.type.getName());
                }
            }
            // Modern Ed22519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
            case PublicKeyAlgorithmTags.Ed25519:
            {
                byte[] pointEnc = new byte[Ed25519PublicKeyParameters.KEY_SIZE];
                ((Ed25519PublicKeyParameters)pubKey).encode(pointEnc, 0);
                return new Ed25519PublicBCPGKey(pointEnc);
            }
            // Modern Ed448 (1.3.101.113)
            case PublicKeyAlgorithmTags.Ed448:
            {
                byte[] pointEnc = new byte[Ed448PublicKeyParameters.KEY_SIZE];
                ((Ed448PublicKeyParameters)pubKey).encode(pointEnc, 0);
                return new Ed448PublicBCPGKey(pointEnc);
            }
            // Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
            case PublicKeyAlgorithmTags.X25519:
            {
                byte[] pointEnc = new byte[X25519PublicKeyParameters.KEY_SIZE];
                ((X25519PublicKeyParameters)pubKey).encode(pointEnc, 0);
                return new X25519PublicBCPGKey(pointEnc);
            }
            // Modern X448 (1.3.101.111)
            case PublicKeyAlgorithmTags.X448:
            {
                byte[] pointEnc = new byte[X448PublicKeyParameters.KEY_SIZE];
                ((X448PublicKeyParameters)pubKey).encode(pointEnc, 0);
                return new X448PublicBCPGKey(pointEnc);
            }

            default:
            {
                throw new PGPException("unknown public key algorithm encountered: " + algorithm) {
    }
    }

    public func implGetPublicKeyX509(eddsaK: OctetArrayBCPGKey, algorithm: ASN1ObjectIdentifier): AsymmetricKeyParameter {
    let pEnc: Array<Int8> = Arrays.clone(eddsaK.getKey())
    return PublicKeyFactory.createKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(algorithm),            Arrays.copyOfRange(pEnc, 0, pEnc.size)))
    }

    public func implGetParametersEC(ecPub: ECPublicBCPGKey): ECNamedDomainParameters {
    let curveOID: ASN1ObjectIdentifier = ecPub.getCurveOID()
    let x9: X9ECParameters = BcUtil.getX9Parameters(curveOID)
    return new ECNamedDomainParameters(curveOID, x9.getCurve(), x9.getG(), x9.getN(), x9.getH())
    }

    public func implGetPrivateKeyEC(ecPub: ECPublicBCPGKey, ecPriv: ECSecretBCPGKey): AsymmetricKeyParameter {
    let parameters: ECNamedDomainParameters = implGetParametersEC(ecPub)
    return new ECPrivateKeyParameters(ecPriv.getX(), parameters)
    }

    public func implGetPrivateKeyPKCS8(algorithm: ASN1ObjectIdentifier, keySize: Int64, privPk: BCPGKey): AsymmetricKeyParameter {
    return PrivateKeyFactory.createKey(getPrivateKeyInfo(algorithm, BigIntegers.asUnsignedByteArray(keySize, ((EdSecretBCPGKey)privPk).getX())))
    }

    public func implGetPublicKeyEC(ecPub: ECPublicBCPGKey): AsymmetricKeyParameter {
    let parameters: ECNamedDomainParameters = implGetParametersEC(ecPub)
    let pubPoint: ECPoint = BcUtil.decodePoint(ecPub.getEncodedPoint(), parameters.getCurve())
    return ECPublicKeyParameters(pubPoint, parameters)
    }

}