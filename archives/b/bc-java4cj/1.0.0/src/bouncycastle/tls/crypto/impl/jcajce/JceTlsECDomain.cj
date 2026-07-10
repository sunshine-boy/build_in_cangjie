// JceTlsECDomain.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceTlsECDomain
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jce::interfaces::ECPrivateKey
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::jce::spec::ECPublicKeySpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsCryptoException
use bouncycastle::tls::crypto::TlsECConfig
use bouncycastle::tls::crypto::TlsECDomain
use javax::crypto::SecretKey
use std::io
use std::math
use std::security

interface for {

    public func calculateECDHAgreement(privateKey: ECPrivateKey, publicKey: ECPublicKey): JceTlsSecret {
    try        {
            /*
             * RFC 4492 5.10. Note that this octet string (Z in IEEE 1363 terminology) as output by
             * FE2OSP, the Field Element to Octet String Conversion Primitive, has constant length for
             * any given field; leading zeros found in this octet string MUST NOT be truncated.
             *
             * We use the convention established by the JSSE to signal this by asking for "TlsPremasterSecret".
             */
            byte[] secret = crypto.calculateKeyAgreement("ECDH", privateKey, publicKey, "TlsPremasterSecret");

            return crypto.adoptLocalSecret(secret);
        }
    catch (GeneralSecurityException e)        {
            throw new TlsCryptoException("cannot calculate secret", e);
        }
    }

    public func createECDH(): TlsAgreement {
    return JceTlsECDH(this)
    }

    public func decodePoint(encoding: Array<Int8>): ECPoint {
    return ecCurve.decodePoint(encoding)
    }

    public func decodePublicKey(encoding: Array<Int8>): ECPublicKey {
    try        {
            KeyFactory keyFact = crypto.getHelper().createKeyFactory("EC");
            ECPoint point = decodePoint(encoding);
            ECPublicKeySpec keySpec = new ECPublicKeySpec(
                ecParameterSpec.getCurve().createPoint(point.getAffineXCoord().toBigInteger(), point.getAffineYCoord().toBigInteger()),
                ecParameterSpec);
            return (ECPublicKey)keyFact.generatePublic(keySpec);
        }
    catch (Exception e)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
        }
    }

    public func encodePoint(point: ECPoint): Array<Int8> {
    return point.getEncoded(false)
    }

    public func encodePublicKey(publicKey: ECPublicKey): Array<Int8> {
    let w: ECPoint = publicKey.getQ()
    return encodePoint(ecCurve.createPoint(w.getAffineXCoord().toBigInteger(), w.getAffineYCoord().toBigInteger()))
    // was   ecCurve.createPoint(w.getAffineX(), w.getAffineY()));
    }

    public func generateKeyPair(): KeyPair {
    try        {
            KeyPairGenerator keyPairGenerator = crypto.getHelper().createKeyPairGenerator("EC");
            keyPairGenerator.initialize(ecGenSpec, crypto.getSecureRandom());
            return keyPairGenerator.generateKeyPair();
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException("unable to create key pair: " + e.getMessage(), e);
        }
    }

    public func init(namedGroup: Int64) {
    this.ecCurve = null
    this.ecGenSpec = null
    this.ecParameterSpec = null
    if (!NamedGroup.refersToASpecificCurve(namedGroup)) {
        return
    }
    let curveName: String = NamedGroup.getCurveName(namedGroup)
    if (curveName == null) {
        return
    }
    try        {
            AlgorithmParameters ecDomain = crypto.getHelper().createAlgorithmParameters("EC");

            this.ecGenSpec = new ECNamedCurveGenParameterSpec(curveName);

            try
            {
                // Try the "modern" way
                ecDomain.init(ecGenSpec);
                // It's a bit inefficient to do this conversion every time
                ECParameterSpec ecSpec = (ECParameterSpec)ecDomain.getParameterSpec(ECParameterSpec.class);

                this.ecCurve = ecSpec.getCurve(); //  convertCurve(ecSpec.getCurve(), ecSpec.getN(), ecSpec.getH().intValue());
                this.ecParameterSpec = ecSpec;
            }
            catch (Exception e)
            {
                // Try a more round about way (the IBM JCE is an example of this)
                KeyPairGenerator kpGen = crypto.getHelper().createKeyPairGenerator("EC");

                kpGen.initialize(ecGenSpec, crypto.getSecureRandom());

                KeyPair kp = kpGen.generateKeyPair();

                // ECParameterSpec ecSpec = ((ECPrivateKey)kp.getPrivate()).getParams();
                ECParameterSpec ecSpec = (ECParameterSpec)ecDomain.getParameterSpec(ECParameterSpec.class);
                this.ecCurve = ecSpec.getCurve(); //  convertCurve(ecSpec.getCurve(), ecSpec.getOrder(), ecSpec.getCofactor());
                this.ecParameterSpec = ecSpec;
            }
        }
        catch (GeneralSecurityException e)
        {
            throw Exceptions.illegalStateException("unable to create key pair: " + e.getMessage(), e);
        }
    }

    static public func convertCurve(ec: EllipticCurve, order: BigInt, cofactor: Int64): ECCurve {
    //        ECField field = ec.getField();
    //        BigInteger a = ec.getA();
    //        BigInteger b = ec.getB();
    //
    //        if (field instanceof ECFieldFp)
    //        {
    //            return new ECCurve.Fp(((ECFieldFp)field).getP(), a, b, order, BigInteger.valueOf(cofactor));
    //        }
    //        else
    //        {
    //            ECFieldF2m fieldF2m = (ECFieldF2m)field;
    //            int m = fieldF2m.getM();
    //            int ks[] = convertMidTerms(fieldF2m.getMidTermsOfReductionPolynomial());
    //            return new ECCurve.F2m(m, ks[0], ks[1], ks[2], a, b, order, BigInteger.valueOf(cofactor));
    //        }
    //
    }

    static public func convertMidTerms(k: Array<Int64>): Array<Int64> {
    let res: Array<Int64> = Array<Int64>(3)
    if (k.size == 1) {
        res[0] = k[0]
    }
    else        {
            if (k.size != 3)
            {
                throw new IllegalArgumentException("Only Trinomials and pentanomials supported");
            }

            if (k[0] < k[1] && k[0] < k[2])
            {
                res[0] = k[0];
                if (k[1] < k[2])
                {
                    res[1] = k[1];
                    res[2] = k[2];
                }
                else
                {
                    res[1] = k[2];
                    res[2] = k[1];
                }
            }
            else if (k[1] < k[2])
            {
                res[0] = k[1];
                if (k[0] < k[2])
                {
                    res[1] = k[0];
                    res[2] = k[2];
                }
                else
                {
                    res[1] = k[2];
                    res[2] = k[0];
                }
            }
            else
            {
                res[0] = k[2];
                if (k[0] < k[1])
                {
                    res[1] = k[0];
                    res[2] = k[1];
                }
                else
                {
                    res[1] = k[1];
                    res[2] = k[0];
                }
            }
        }
    return res
    }

}