// JcaPGPKeyConverter.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyConverter
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cryptlib::CryptlibObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::gnu::GNUObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::asn1::x9::X9ObjectIdentifiers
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
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::RSAPublicBCPGKey
use bouncycastle::bcpg::RSASecretBCPGKey
use bouncycastle::bcpg::X25519PublicBCPGKey
use bouncycastle::bcpg::X25519SecretBCPGKey
use bouncycastle::bcpg::X448PublicBCPGKey
use bouncycastle::bcpg::X448SecretBCPGKey
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::jce::interfaces::ECPrivateKey
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::jce::spec::ECPrivateKeySpec
use bouncycastle::jce::spec::ECPublicKeySpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::rfc7748::X25519
use bouncycastle::math::ec::rfc7748::X448
use bouncycastle::math::ec::rfc8032::Ed25519
use bouncycastle::math::ec::rfc8032::Ed448
use bouncycastle::openpgp::PGPAlgorithmParameters
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKdfParameters
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::openpgp::operator::PGPKeyConverter
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::DHPrivateKeySpec
use javax::crypto::spec::DHPublicKeySpec
use std::collection
use std::io
use std::math
use std::security

interface JcaPGPKeyConverter {

    public func setProvider(provider: Provider): JcaPGPKeyConverter {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func getPGPPrivateKey(pub: PGPPublicKey, privKey: PrivateKey): PGPPrivateKey {
    let privPk: BCPGKey = getPrivateBCPGKey(pub, privKey)
    return new PGPPrivateKey(pub.getKeyID(), pub.getPublicKeyPacket(), privPk)
    }

    public func getPGPPublicKey(algorithm: Int64, algorithmParameters: PGPAlgorithmParameters, pubKey: PublicKey, time: Date): PGPPublicKey {
    return getPGPPublicKey(PublicKeyPacket.VERSION_4, algorithm, algorithmParameters, pubKey, time)
    }

    public func getPrivateKey(privKey: PGPPrivateKey): PrivateKey {
    if (privKey instanceof JcaPGPPrivateKey)        {
            return ((JcaPGPPrivateKey)privKey).getPrivateKey() {
    }
    final PublicKeyPacket pubPk = privKey.getPublicKeyPacket()
    final BCPGKey privPk = privKey.getPrivateKeyDataPacket()
    try        {
            switch (pubPk.getAlgorithm())
            {
            case PublicKeyAlgorithmTags.DSA:
            {
                DSAPublicBCPGKey dsaPub = (DSAPublicBCPGKey)pubPk.getKey();
                DSASecretBCPGKey dsaPriv = (DSASecretBCPGKey)privPk;
                DSAPrivateKeySpec dsaPrivSpec = new DSAPrivateKeySpec(dsaPriv.getX(), dsaPub.getP(), dsaPub.getQ(),
                    dsaPub.getG());
                return implGeneratePrivate("DSA", dsaPrivSpec);
            }

            case PublicKeyAlgorithmTags.ECDH:
            {
                ECDHPublicBCPGKey ecdhPub = (ECDHPublicBCPGKey)pubPk.getKey();
                ECSecretBCPGKey ecdhK = (ECSecretBCPGKey)privPk;

                // Legacy XDH on Curve25519 (legacy X25519)
                // 1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110
                if (JcaJcePGPUtil.isX25519(ecdhPub.getCurveOID()))
                {
                    // 'reverse' because the native format for X25519 private keys is little-endian
                    return implGeneratePrivate("XDH", new Operation()
                    {
                        public PrivateKeyInfo getPrivateKeyInfos()
                            throws IOException
                        {
                            return getPrivateKeyInfo(EdECObjectIdentifiers.id_X25519,
                                                    Arrays.reverseInPlace(BigIntegers.asUnsignedByteArray(((ECSecretBCPGKey)privPk).getX())));
                        }
                    });
                }
                // Legacy X448 (1.3.101.111)
                else if (EdECObjectIdentifiers.id_X448 == ecdhPub.getCurveOID())
                {
                    // 'reverse' because the native format for X448 private keys is little-endian (?)
                    return implGeneratePrivate("XDH", new Operation()
                    {
                        public PrivateKeyInfo getPrivateKeyInfos()
                            throws IOException
                        {
                            return getPrivateKeyInfo(EdECObjectIdentifiers.id_X448,
                                                        Arrays.reverseInPlace(BigIntegers.asUnsignedByteArray(((ECSecretBCPGKey)privPk).getX())));

                        }
                    });
                }
                // Brainpool, NIST etc.
                else
                {
                    return implGetPrivateKeyEC("ECDH", ecdhPub, ecdhK);
                }
            }
            // Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
            case PublicKeyAlgorithmTags.X25519:
            {
                return implGeneratePrivate("XDH", new Operation()
                {
                    public PrivateKeyInfo getPrivateKeyInfos()
                        throws IOException
                    {
                        return getPrivateKeyInfo(EdECObjectIdentifiers.id_X25519,
                                            X25519SecretBCPGKey.LENGTH, privPk.getEncoded());
                    }
                });
            }
            // Modern X448 (1.3.101.111)
            case PublicKeyAlgorithmTags.X448:
            {
                return implGeneratePrivate("XDH", new Operation()
                {
                    public PrivateKeyInfo getPrivateKeyInfos()
                        throws IOException
                    {
                        return getPrivateKeyInfo(EdECObjectIdentifiers.id_X448,
                                            X448SecretBCPGKey.LENGTH, privPk.getEncoded());
                    }
                });
            }
            case PublicKeyAlgorithmTags.ECDSA:
            {
                return implGetPrivateKeyEC("EC", (ECDSAPublicBCPGKey)pubPk.getKey(), (ECSecretBCPGKey)privPk);
            }
            // Legacy EdDSA (legacy Ed448, legacy Ed25519)
            case PublicKeyAlgorithmTags.EDDSA_LEGACY:
            {
                EdDSAPublicBCPGKey eddsaPub = (EdDSAPublicBCPGKey) pubPk.getKey();
                // Legacy Ed448 (1.3.101.113)
                if (EdECObjectIdentifiers.id_Ed448 == eddsaPub.getCurveOID())
                {
                    return implGeneratePrivate("EdDSA", new Operation()
                    {
                        public PrivateKeyInfo getPrivateKeyInfos()
                            throws IOException
                        {
                            return getPrivateKeyInfo(EdECObjectIdentifiers.id_Ed448,
                                                    BigIntegers.asUnsignedByteArray(Ed448.SECRET_KEY_SIZE, ((EdSecretBCPGKey)privPk).getX()));
                        }
                    });
                }
                // Legacy Ed25519
                // 1.3.6.1.4.1.11591.15.1 & 1.3.101.112
                return implGeneratePrivate("EdDSA", new Operation()
                {
                    public PrivateKeyInfo getPrivateKeyInfos()
                        throws IOException
                    {
                        return getPrivateKeyInfo(EdECObjectIdentifiers.id_Ed25519,
                                            BigIntegers.asUnsignedByteArray(Ed25519.SECRET_KEY_SIZE, ((EdSecretBCPGKey)privPk).getX()));
                    }
                });
            }
            // Modern Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
            case PublicKeyAlgorithmTags.Ed25519:
            {
                return implGeneratePrivate("EdDSA", new Operation()
                {
                    public PrivateKeyInfo getPrivateKeyInfos()
                        throws IOException
                    {
                        return getPrivateKeyInfo(EdECObjectIdentifiers.id_Ed25519,
                                            Ed25519SecretBCPGKey.LENGTH, privPk.getEncoded());
                    }
                });
            }
            // Modern Ed448 (1.3.101.113)
            case PublicKeyAlgorithmTags.Ed448:
            {
                return implGeneratePrivate("EdDSA", new Operation()
                {
                    public PrivateKeyInfo getPrivateKeyInfos()
                        throws IOException
                    {
                        return getPrivateKeyInfo(EdECObjectIdentifiers.id_Ed448,
                                            Ed448SecretBCPGKey.LENGTH, privPk.getEncoded());
                    }
                });
            }
            case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
            case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
            {
                ElGamalPublicBCPGKey elPub = (ElGamalPublicBCPGKey)pubPk.getKey();
                ElGamalSecretBCPGKey elPriv = (ElGamalSecretBCPGKey)privPk;
                DHPrivateKeySpec elSpec = new DHPrivateKeySpec(elPriv.getX(), elPub.getP(), elPub.getG());
                return implGeneratePrivate("ElGamal", elSpec);
            }

            case PublicKeyAlgorithmTags.RSA_ENCRYPT:
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_SIGN:
            {
                RSAPublicBCPGKey rsaPub = (RSAPublicBCPGKey)pubPk.getKey();
                RSASecretBCPGKey rsaPriv = (RSASecretBCPGKey)privPk;
                RSAPrivateCrtKeySpec rsaPrivSpec = new RSAPrivateCrtKeySpec(rsaPriv.getModulus(),
                    rsaPub.getPublicExponent(), rsaPriv.getPrivateExponent(), rsaPriv.getPrimeP(), rsaPriv.getPrimeQ(),
                    rsaPriv.getPrimeExponentP(), rsaPriv.getPrimeExponentQ(), rsaPriv.getCrtCoefficient());
                return implGeneratePrivate("RSA", rsaPrivSpec);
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

    public func getPrivateKeyInfos(): PrivateKeyInfo {
    return getPrivateKeyInfo(EdECObjectIdentifiers.id_X25519,                                                    Arrays.reverseInPlace(BigIntegers.asUnsignedByteArray(((ECSecretBCPGKey)privPk).getX())))
    }

    public func getPublicKey(publicKey: PGPPublicKey): PublicKey {
    let publicPk: PublicKeyPacket = publicKey.getPublicKeyPacket()
    try        {
            switch (publicPk.getAlgorithm())
            {
            case PublicKeyAlgorithmTags.DSA:
            {
                DSAPublicBCPGKey dsaK = (DSAPublicBCPGKey)publicPk.getKey();
                DSAPublicKeySpec dsaSpec = new DSAPublicKeySpec(dsaK.getY(), dsaK.getP(), dsaK.getQ(), dsaK.getG());
                return implGeneratePublic("DSA", dsaSpec);
            }

            case PublicKeyAlgorithmTags.ECDH:
            {
                ECDHPublicBCPGKey ecdhK = (ECDHPublicBCPGKey)publicPk.getKey();

                // Legacy XDH on Curve25519 (legacy X25519)
                // 1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110
                if (JcaJcePGPUtil.isX25519(ecdhK.getCurveOID()))
                {
                    return get25519PublicKey(ecdhK.getEncodedPoint(), EdECObjectIdentifiers.id_X25519, "XDH", "Curve");
                }
                // Legacy X448 (1.3.101.111)
                else if (ecdhK.getCurveOID().equals(EdECObjectIdentifiers.id_X448))
                {
                    return get448PublicKey(ecdhK.getEncodedPoint(), EdECObjectIdentifiers.id_X448, "XDH", "Curve");
                }
                // Brainpool, NIST etc.
                else
                {
                    return implGetPublicKeyEC("ECDH", ecdhK);
                }
            }
            // Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
            case PublicKeyAlgorithmTags.X25519:
            {
                return implGetPublicKeyX509(publicPk.getKey().getEncoded(), 0, EdECObjectIdentifiers.id_X25519, "XDH");
            }
            // Modern X448 (1.3.101.111)
            case PublicKeyAlgorithmTags.X448:
            {
                return implGetPublicKeyX509(publicPk.getKey().getEncoded(), 0, EdECObjectIdentifiers.id_X448, "XDH");
            }
            case PublicKeyAlgorithmTags.ECDSA:
            {
                return implGetPublicKeyEC("EC", (ECDSAPublicBCPGKey) publicPk.getKey());
            }
            // Legacy EdDSA (legacy Ed448, legacy Ed25519)
            case PublicKeyAlgorithmTags.EDDSA_LEGACY:
            {
                EdDSAPublicBCPGKey eddsaKey = (EdDSAPublicBCPGKey) publicPk.getKey();
                // Legacy Ed448 (1.3.101.113)
                if (EdECObjectIdentifiers.id_Ed448 == eddsaKey.getCurveOID())
                {
                    return get448PublicKey(eddsaKey.getEncodedPoint(), EdECObjectIdentifiers.id_Ed448, "EdDSA", "Ed");
                }
                // Legacy Ed25519
                // 1.3.6.1.4.1.11591.15.1 & 1.3.101.112
                else
                {
                    return get25519PublicKey(eddsaKey.getEncodedPoint(), EdECObjectIdentifiers.id_Ed25519, "EdDSA", "Ed");
                }
            }
            // Modern Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
            case PublicKeyAlgorithmTags.Ed25519:
            {
                return implGetPublicKeyX509(publicPk.getKey().getEncoded(),
                        0, EdECObjectIdentifiers.id_Ed25519, "EdDSA");
            }
            // Modern Ed448 (1.3.101.113)
            case PublicKeyAlgorithmTags.Ed448:
            {
                return implGetPublicKeyX509(publicPk.getKey().getEncoded(),
                    0, EdECObjectIdentifiers.id_Ed448, "EdDSA");
            }
            case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
            case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
            {
                ElGamalPublicBCPGKey elK = (ElGamalPublicBCPGKey)publicPk.getKey();
                DHPublicKeySpec elSpec = new DHPublicKeySpec(elK.getY(), elK.getP(), elK.getG());
                return implGeneratePublic("ElGamal", elSpec);
            }

            case PublicKeyAlgorithmTags.RSA_ENCRYPT:
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_SIGN:
            {
                RSAPublicBCPGKey rsaK = (RSAPublicBCPGKey)publicPk.getKey();
                RSAPublicKeySpec rsaSpec = new RSAPublicKeySpec(rsaK.getModulus(), rsaK.getPublicExponent());
                return implGeneratePublic("RSA", rsaSpec);
            }

            default:
                throw new PGPException("unknown public key algorithm encountered: " + publicPk.getAlgorithm());
            }
        }
    catch (PGPException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new PGPException("exception constructing public key", e);
        }
    }

    public func getECParameterSpec(curveOid: ASN1ObjectIdentifier): ECParameterSpec {
    let params: AlgorithmParameters = helper.createAlgorithmParameters("EC")
    params.init(new X962Parameters(curveOid).getEncoded())
    return (org.bouncycastle.jce.spec.ECParameterSpec)params.getParameterSpec(ECParameterSpec.class)
    }

    public func getPrivateBCPGKey(privKey: PrivateKey, operation: BCPGKeyOperation): BCPGKey {
    let pInfo: PrivateKeyInfo = PrivateKeyInfo.getInstance(privKey.getEncoded())
    try        {
            return operation.getBCPGKey(ASN1OctetString.getInstance(pInfo.parsePrivateKey()).getOctets());
        }
    catch (IOException e)        {
            throw new PGPException(e.getMessage(), e);
        }
    }

    public func getBCPGKey(key: Array<Int8>): BCPGKey {
    return new ECSecretBCPGKey(BigInt(1, Arrays.reverse(key)))
    }

    public func getPublicBCPGKey(algorithm: Int64, algorithmParameters: PGPAlgorithmParameters, pubKey: PublicKey): BCPGKey {
    match (algorithm)        {
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_ENCRYPT:
            case PublicKeyAlgorithmTags.RSA_SIGN:
            {
                RSAPublicKey rK = (RSAPublicKey) pubKey;
                return new RSAPublicBCPGKey(rK.getModulus(), rK.getPublicExponent());
            }
            case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
            case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
            {
                DHPublicKey egK = (DHPublicKey) pubKey;
                return new ElGamalPublicBCPGKey(egK.getParams().getP(), egK.getParams().getG(), egK.getY());
            }
            case PublicKeyAlgorithmTags.DSA:
            {
                DSAPublicKey dK = (DSAPublicKey) pubKey;
                DSAParams dP = dK.getParams();
                return new DSAPublicBCPGKey(dP.getP(), dP.getQ(), dP.getG(), dK.getY());
            }

            case PublicKeyAlgorithmTags.DIFFIE_HELLMAN:
            {
                DHPublicKey eK = (DHPublicKey) pubKey;
                DHParameterSpec eS = eK.getParams();
                return new ElGamalPublicBCPGKey(eS.getP(), eS.getG(), eK.getY());
            }

            case PublicKeyAlgorithmTags.ECDH:
            case PublicKeyAlgorithmTags.ECDSA:
            {
                SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(pubKey.getEncoded());

                // TODO: should probably match curve by comparison as well
                ASN1Encodable enc = keyInfo.getAlgorithm().getAlgorithm();
                ASN1ObjectIdentifier curveOid;
                curveOid = ASN1ObjectIdentifier.getInstance(enc);

                // BCECPublicKey uses explicit parameter encoding, so we need to find the named curve manually
                if (X9ObjectIdentifiers.id_ecPublicKey == curveOid)
                {
                    enc = getNamedCurveOID(X962Parameters.getInstance(keyInfo.getAlgorithm().getParameters()));
                    ASN1ObjectIdentifier nCurveOid = ASN1ObjectIdentifier.getInstance(enc);
                    if (nCurveOid != null)
                    {
                        curveOid = nCurveOid;
                    }
                }

                // Legacy XDH on Curve25519 (legacy X25519)
                // 1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110
                if (pubKey.getAlgorithm().regionMatches(true, 0, "X2", 0, 2))
                {
                    PGPKdfParameters kdfParams = implGetKdfParameters(CryptlibObjectIdentifiers.curvey25519, algorithmParameters);

                    return new ECDHPublicBCPGKey(CryptlibObjectIdentifiers.curvey25519, BigInt(1, getPointEncUncompressed(pubKey, X25519.SCALAR_SIZE)),
                                kdfParams.getHashAlgorithm(), kdfParams.getSymmetricWrapAlgorithm());
                }
                // Legacy X448 (1.3.101.111)
                if (pubKey.getAlgorithm().regionMatches(true, 0, "X4", 0, 2))
                {

                    PGPKdfParameters kdfParams = implGetKdfParameters(EdECObjectIdentifiers.id_X448, algorithmParameters);

                    return new ECDHPublicBCPGKey(EdECObjectIdentifiers.id_X448, BigInt(1, getPointEncUncompressed(pubKey, X448.SCALAR_SIZE)),
                                kdfParams.getHashAlgorithm(), kdfParams.getSymmetricWrapAlgorithm());
                }
                // sun.security.ec.XDHPublicKeyImpl returns "XDH" for getAlgorithm()
                // In this case we need to determine the curve by looking at the length of the encoding :/
                else if (pubKey.getAlgorithm().regionMatches(true, 0, "XDH", 0, 3))
                {
                    // Legacy X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
                    if (X25519.SCALAR_SIZE + 12 == pubKey.getEncoded().length) // + 12 for some reason
                    {
                        PGPKdfParameters kdfParams = implGetKdfParameters(CryptlibObjectIdentifiers.curvey25519, algorithmParameters);

                        return new ECDHPublicBCPGKey(CryptlibObjectIdentifiers.curvey25519, BigInt(1, getPointEncUncompressed(pubKey, X25519.SCALAR_SIZE)),
                                    kdfParams.getHashAlgorithm(), kdfParams.getSymmetricWrapAlgorithm());
                    }
                    // Legacy X448 (1.3.101.111)
                    else
                    {
                        PGPKdfParameters kdfParams = implGetKdfParameters(EdECObjectIdentifiers.id_X448, algorithmParameters);

                        return new ECDHPublicBCPGKey(EdECObjectIdentifiers.id_X448, BigInt(1, getPointEncUncompressed(pubKey, X448.SCALAR_SIZE)),
                                    kdfParams.getHashAlgorithm(), kdfParams.getSymmetricWrapAlgorithm());
                    }
                }

                X9ECParametersHolder params = ECNamedCurveTable.getByOIDLazy(curveOid);

                ASN1OctetString key = new DEROctetString(keyInfo.getPublicKeyData().getBytes());
                X9ECPoint derQ = new X9ECPoint(params.getCurve(), key);

                if (algorithm == PGPPublicKey.ECDH)
                {

                    PGPKdfParameters kdfParams = implGetKdfParameters(curveOid, algorithmParameters);

                    return new ECDHPublicBCPGKey(curveOid, derQ.getPoint(), kdfParams.getHashAlgorithm(),
                            kdfParams.getSymmetricWrapAlgorithm());
                }
                else
                {
                    return new ECDSAPublicBCPGKey(curveOid, derQ.getPoint());
                }
            }

            case PublicKeyAlgorithmTags.EDDSA_LEGACY:
            {
                // Legacy Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
                if (pubKey.getAlgorithm().regionMatches(true, 0, "ED2", 0, 3))
                {
                    return new EdDSAPublicBCPGKey(GNUObjectIdentifiers.Ed25519, BigInt(1, getPointEncUncompressed(pubKey, Ed25519.PUBLIC_KEY_SIZE)));
                }
                // Legacy Ed448 (1.3.101.113)
                if (pubKey.getAlgorithm().regionMatches(true, 0, "ED4", 0, 3))
                {
                    return new EdDSAPublicBCPGKey(EdECObjectIdentifiers.id_Ed448, BigInt(1, getPointEncUncompressed(pubKey, Ed448.PUBLIC_KEY_SIZE)));
                }
                // Manual matching on curve encoding length
                else
                {
                    // sun.security.ec.ed.EdDSAPublicKeyImpl returns "EdDSA" for getAlgorithm()
                    // if algorithm is just EdDSA, we need to detect the curve based on encoding length :/
                    if (pubKey.getEncoded().length == 12 + Ed25519.PUBLIC_KEY_SIZE) // +12 for some reason
                    {
                        // Legacy Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
                        return new EdDSAPublicBCPGKey(GNUObjectIdentifiers.Ed25519, BigInt(1, getPointEncUncompressed(pubKey, Ed25519.PUBLIC_KEY_SIZE)));
                    }
                    else
                    {
                        // Legacy Ed448 (1.3.101.113)
                        return new EdDSAPublicBCPGKey(EdECObjectIdentifiers.id_Ed448, BigInt(1, getPointEncUncompressed(pubKey, Ed448.PUBLIC_KEY_SIZE)));
                    }
                }
            }

            // Modern Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
            case PublicKeyAlgorithmTags.Ed25519:
            {
                return getPublicBCPGKey(pubKey, Ed25519PublicBCPGKey.LENGTH, new BCPGKeyOperation()
                {
                    public BCPGKey getBCPGKey(byte[] key)
                    {
                        return new Ed25519PublicBCPGKey(key);
                    }
                });
            }

            // Modern Ed448 (1.3.101.113)
            case PublicKeyAlgorithmTags.Ed448:
            {
                return getPublicBCPGKey(pubKey, Ed448PublicBCPGKey.LENGTH, new BCPGKeyOperation()
                {
                    public BCPGKey getBCPGKey(byte[] key)
                    {
                        return new Ed448PublicBCPGKey(key);
                    }
                });
            }

            // Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
            case PublicKeyAlgorithmTags.X25519:
            {
                return getPublicBCPGKey(pubKey, X25519PublicBCPGKey.LENGTH, new BCPGKeyOperation()
                {
                    public BCPGKey getBCPGKey(byte[] key)
                    {
                        return new X25519PublicBCPGKey(key);
                    }
                });
            }
            // Modern X448 (1.3.101.111)
            case PublicKeyAlgorithmTags.X448:
            {
                return getPublicBCPGKey(pubKey, X448PublicBCPGKey.LENGTH, new BCPGKeyOperation()
                {
                    public BCPGKey getBCPGKey(byte[] key)
                    {
                        return new X448PublicBCPGKey(key);
                    }
                });
            }

            default:
                throw new PGPException("unknown public key algorithm encountered: " + algorithm) {
    }
    }

    public func getNamedCurveOID(ecParams: X962Parameters): ASN1Encodable {
    var curve: ECCurve? = null
    if (ecParams.isNamedCurve())        {
            return ASN1ObjectIdentifier.getInstance(ecParams.getParameters()) {
    }
    else if (ecParams.isImplicitlyCA())        {
            curve = ((X9ECParameters)CryptoServicesRegistrar.getProperty(CryptoServicesRegistrar.Property.EC_IMPLICITLY_CA)).getCurve();
        }
    else        {
            curve = X9ECParameters.getInstance(ecParams.getParameters()).getCurve();
        }
    // Iterate through all registered curves to find applicable OID
    cable OID        Enumeration names = ECNamedCurveTable.getNames()
    while (names.hasMoreElements())        {
            String name = (String)names.nextElement();
            X9ECParameters parms = ECNamedCurveTable.getByName(name);
            if (curve == parms.getCurve())
            {
                return ECNamedCurveTable.getOID(name) {
        }
    }
    return null
    }

    public func getPointEncUncompressed(pubKey: PublicKey, publicKeySize: Int64): Array<Int8> {
    let pubInfo: Array<Int8> = SubjectPublicKeyInfo.getInstance(pubKey.getEncoded()).getPublicKeyData().getBytes()
    let pointEnc: Array<Int8> = Array<Int8>(1 + publicKeySize)
    pointEnc[0] = 0x40
    //offset with pointEnc.length - pubInfo.length to avoid leading zero issue
    ro issue        Array::copyOf(pubInfo,  pubInfo.size)
    return pointEnc
    }

    public func implGeneratePrivate(keyAlgorithm: String, operation: Operation): PrivateKey {
    let pkcs8Spec: PKCS8EncodedKeySpec = new PKCS8EncodedKeySpec(operation.getPrivateKeyInfos().getEncoded())
    let keyFactory: KeyFactory = helper.createKeyFactory(keyAlgorithm)
    return keyFactory.generatePrivate(pkcs8Spec)
    }

    public func implGeneratePublic(keyAlgorithm: String, keySpec: KeySpec): PublicKey {
    let keyFactory: KeyFactory = helper.createKeyFactory(keyAlgorithm)
    return keyFactory.generatePublic(keySpec)
    }

    public func implGetPublicKeyX509(pEnc: Array<Int8>, pEncOff: Int64, algorithm: ASN1ObjectIdentifier, keyAlgorithm: String): PublicKey {
    return implGeneratePublic(keyAlgorithm, new X509EncodedKeySpec(new SubjectPublicKeyInfo(            new AlgorithmIdentifier(algorithm), Arrays.copyOfRange(pEnc, pEncOff, pEnc.size)).getEncoded()))
    }

    public func implGetPrivateKeyEC(keyAlgorithm: String, ecPub: ECPublicBCPGKey, ecPriv: ECSecretBCPGKey): PrivateKey {
    let curveOid: ASN1ObjectIdentifier = ecPub.getCurveOID()
    let ecPrivSpec: ECPrivateKeySpec = new ECPrivateKeySpec(ecPriv.getX(), getECParameterSpec(curveOid))
    return implGeneratePrivate(keyAlgorithm, ecPrivSpec)
    }

    public func implGetPublicKeyEC(keyAlgorithm: String, ecPub: ECPublicBCPGKey): PublicKey {
    let curveOID: ASN1ObjectIdentifier = ecPub.getCurveOID()
    let x9Params: X9ECParameters = JcaJcePGPUtil.getX9Parameters(curveOID)
    let ecPubPoint: ECPoint = JcaJcePGPUtil.decodePoint(ecPub.getEncodedPoint(), x9Params.getCurve())
    let ecPubSpec: ECPublicKeySpec = new ECPublicKeySpec(            x9Params.getCurve().createPoint(                ecPubPoint.getAffineXCoord().toBigInteger(),                ecPubPoint.getAffineYCoord().toBigInteger()),            getECParameterSpec(curveOID))
    return implGeneratePublic(keyAlgorithm, ecPubSpec)
    }

    public func get25519PublicKey(x: BigInt, algorithm: ASN1ObjectIdentifier, keyAlgorithm: String, name: String): PublicKey {
    let pEnc: Array<Int8> = BigIntegers.asUnsignedByteArray(x)
    // skip the 0x40 header byte.
    der byte.        if (pEnc.size < 1 || 0x40 != pEnc[0])        {
            throw new IllegalArgumentException("Invalid " + name + "25519 public key");
        }
    return implGetPublicKeyX509(pEnc, 1, algorithm, keyAlgorithm)
    }

    public func get448PublicKey(x: BigInt, algorithm: ASN1ObjectIdentifier, keyAlgorithm: String, name: String): PublicKey {
    let pEnc: Array<Int8> = BigIntegers.asUnsignedByteArray(x)
    // skip the 0x40 header byte.
    der byte.        if (pEnc.size < 1 || 0x40 != pEnc[0])        {
            throw new IllegalArgumentException("Invalid " + name + "448 public key");
        }
    return implGetPublicKeyX509(pEnc, 1, algorithm, keyAlgorithm)
    }

}