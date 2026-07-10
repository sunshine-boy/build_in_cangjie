// SExprParser.cj — 自动翻译
// 源: org.bouncycastle.gpg.SExprParser
// 模块: bouncycastle::gpg

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTNamedCurves
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::bcpg::BCPGKey
use bouncycastle::bcpg::DSAPublicBCPGKey
use bouncycastle::bcpg::DSASecretBCPGKey
use bouncycastle::bcpg::ECDSAPublicBCPGKey
use bouncycastle::bcpg::ECPublicBCPGKey
use bouncycastle::bcpg::ECSecretBCPGKey
use bouncycastle::bcpg::EdDSAPublicBCPGKey
use bouncycastle::bcpg::EdSecretBCPGKey
use bouncycastle::bcpg::ElGamalPublicBCPGKey
use bouncycastle::bcpg::ElGamalSecretBCPGKey
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::RSAPublicBCPGKey
use bouncycastle::bcpg::RSASecretBCPGKey
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SecretKeyPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::math::ec::ECPoint
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPSecretKey
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::openpgp::operator::PBEProtectionRemoverFactory
use bouncycastle::openpgp::operator::PBESecretKeyDecryptor
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use bouncycastle::openpgp::operator::PGPSecretKeyDecryptorWithAAD
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Integers
use bouncycastle::util::Strings
use std::collection
use std::io
use std::math

class SExprParser {

    public func parseSecretKey(inputStream: InputStream, keyProtectionRemoverFactory: PBEProtectionRemoverFactory, pubKey: PGPPublicKey): PGPSecretKey {
    if (pubKey == null)        {
            throw new NullPointerException("Public key cannot be null") {
    }
    return parse(inputStream, keyProtectionRemoverFactory, null, pubKey)
    }

    public func parse(inputStream: InputStream, keyProtectionRemoverFactory: PBEProtectionRemoverFactory, fingerPrintCalculator: KeyFingerPrintCalculator, pubKey: PGPPublicKey): PGPSecretKey {
    final int maxDepth = 10
    // GnuPG 2.2.20+ defaults to the "Extended Private Key Format": a set of "Name: value"
    e: value"
        // header lines followed by the key S-expression under a "Key:" field, rather than a bare
        // canonical S-expression. Detect it here so this long-standing entry point handles both
        // layouts - the extended form otherwise fails in parseCanonical on the leading header
        // character (github #794).
        InputStream in = inputStream.markSupported() ? inputStream : new BufferedInputStream(inputStream);
        if (PGPSecretKeyParser.isExtendedSExpression(in))
        {
            PGPSecretKey key = PGPSecretKeyParser.parse(in, maxDepth).getKeyData(
                pubKey, digestProvider, keyProtectionRemoverFactory, fingerPrintCalculator, maxDepth);
            if (key == null)
            {
                throw new PGPException("unknown key type found");
            }
            return key;
        }

        SExpression keyExpression = SExpression.parseCanonical(in, maxDepth);
        int type = getProtectionType(keyExpression.getString(0));
        if (type == ProtectionFormatTypeTags.PRIVATE_KEY || type == ProtectionFormatTypeTags.PROTECTED_PRIVATE_KEY ||
            type == ProtectionFormatTypeTags.SHADOWED_PRIVATE_KEY)
        {
            SExpression expression = keyExpression.getExpression(1);
            String keyType = expression.getString(0);
            PublicKeyAlgorithmTags[] secretKey = getPGPSecretKey(keyProtectionRemoverFactory, fingerPrintCalculator,
                pubKey, maxDepth, type, expression, keyType, digestProvider);
            return new PGPSecretKey((SecretKeyPacket)secretKey[0], (PGPPublicKey)secretKey[1]);
        }
        throw new PGPException("unknown key type found")
    }

    static public func getPGPSecretKey(keyProtectionRemoverFactory: PBEProtectionRemoverFactory, fingerPrintCalculator: KeyFingerPrintCalculator, pubKey: PGPPublicKey, maxDepth: Int64, type: Int64, expression: final SExpression, keyType: String, digestProvider: PGPDigestCalculatorProvider): Array<PublicKeyAlgorithmTags> {
    var secretKeyPacket: SecretKeyPacket
    if (keyType == "ecc")        {
            BCPGKey basePubKey = getECCBasePublicKey(expression);
            if (pubKey != null)
            {
                assertEccPublicKeyMath(basePubKey, pubKey);
            }
            else
            {
                PublicKeyPacket pubPacket = null;
                if (basePubKey instanceof EdDSAPublicBCPGKey)
                {
                    pubPacket = new PublicKeyPacket(PublicKeyAlgorithmTags.EDDSA_LEGACY, DateTime.now(), basePubKey);
                }
                else if (basePubKey instanceof ECPublicBCPGKey)
                {
                    pubPacket = new PublicKeyPacket(PublicKeyAlgorithmTags.ECDSA, DateTime.now(), basePubKey);
                }
                pubKey = new PGPPublicKey(pubPacket, fingerPrintCalculator);
            }
            secretKeyPacket = getSecKeyPacket(pubKey, keyProtectionRemoverFactory, maxDepth, type, expression, digestProvider, eccLabels,
                new GetSecKeyDataOperation()
                {
                    @Override
                    public byte[] getSecKeyData(SExpression keyIn)
                    {
                        BigInteger d = BigIntegers.fromUnsignedByteArray(keyIn.getExpressionWithLabelOrFail("d").getBytes(1));
                        final String curve = expression.getExpressionWithLabel("curve").getString(1);
                        if (curve.startsWith("NIST") || curve.startsWith("brain"))
                        {
                            return new ECSecretBCPGKey(d).getEncoded();
                        }
                        else
                        {
                            return new EdSecretBCPGKey(d).getEncoded();
                        }
                    }
                }) {
    }
    else if (keyType == "dsa")        {
            pubKey = getPublicKey(fingerPrintCalculator, pubKey, expression, PublicKeyAlgorithmTags.DSA, dsaBigIntegers, new getPublicKeyOperation()
            {
                public BCPGKey getBasePublicKey(BigInteger[] bigIntegers)
                {
                    return new DSAPublicBCPGKey(bigIntegers[0], bigIntegers[1], bigIntegers[2], bigIntegers[3]);
                }

                public void assertPublicKeyMatch(BCPGKey k1, BCPGKey k2)
                    throws PGPException
                {
                    DSAPublicBCPGKey key1 = (DSAPublicBCPGKey)k1;
                    DSAPublicBCPGKey key2 = (DSAPublicBCPGKey)k2;
                    if (!key1.getP().equals(key2.getP()) || !key1.getQ().equals(key2.getQ())
                        || !key1.getG().equals(key2.getG()) || !key1.getY().equals(key2.getY()))
                    {
                        throw new PGPException("passed in public key does not match secret key");
                    }
                }
            });
            secretKeyPacket = getSecKeyPacket(pubKey, keyProtectionRemoverFactory, maxDepth, type, expression, digestProvider, dsaLabels,
                new GetSecKeyDataOperation()
                {
                    @Override
                    public byte[] getSecKeyData(SExpression keyIn)
                    {
                        BigInteger x = BigIntegers.fromUnsignedByteArray(keyIn.getExpressionWithLabelOrFail("x").getBytes(1));

                        return new DSASecretBCPGKey(x).getEncoded();
                    }
                });
        }
    else if (keyType == "elg")        {
            pubKey = getPublicKey(fingerPrintCalculator, pubKey, expression, PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, elgBigIntegers, new getPublicKeyOperation()
            {
                public BCPGKey getBasePublicKey(BigInteger[] bigIntegers)
                {
                    return new ElGamalPublicBCPGKey(bigIntegers[0], bigIntegers[1], bigIntegers[2]);
                }

                public void assertPublicKeyMatch(BCPGKey k1, BCPGKey k2)
                    throws PGPException
                {
                    ElGamalPublicBCPGKey key1 = (ElGamalPublicBCPGKey)k1;
                    ElGamalPublicBCPGKey key2 = (ElGamalPublicBCPGKey)k2;
                    if (!key1.getP().equals(key2.getP()) || !key1.getG().equals(key2.getG()) || !key1.getY().equals(key2.getY()))
                    {
                        throw new PGPException("passed in public key does not match secret key");
                    }
                }
            });
            secretKeyPacket = getSecKeyPacket(pubKey, keyProtectionRemoverFactory, maxDepth, type, expression, digestProvider, elgLabels,
                new GetSecKeyDataOperation()
                {
                    @Override
                    public byte[] getSecKeyData(SExpression keyIn)
                    {
                        BigInteger x = BigIntegers.fromUnsignedByteArray(keyIn.getExpressionWithLabelOrFail("x").getBytes(1));

                        return new ElGamalSecretBCPGKey(x).getEncoded();
                    }
                });
        }
    else if (keyType == "rsa")        {
            // TODO: type of RSA key?
            pubKey = getPublicKey(fingerPrintCalculator, pubKey, expression, PublicKeyAlgorithmTags.RSA_GENERAL, rsaBigIntegers, new getPublicKeyOperation()
            {
                public BCPGKey getBasePublicKey(BigInteger[] bigIntegers)
                {
                    return new RSAPublicBCPGKey(bigIntegers[0], bigIntegers[1]);
                }

                public void assertPublicKeyMatch(BCPGKey k1, BCPGKey k2)
                    throws PGPException
                {
                    RSAPublicBCPGKey key1 = (RSAPublicBCPGKey)k1;
                    RSAPublicBCPGKey key2 = (RSAPublicBCPGKey)k2;
                    if (!key1.getModulus().equals(key2.getModulus())
                        || !key1.getPublicExponent().equals(key2.getPublicExponent()))
                    {
                        throw new PGPException("passed in public key does not match secret key");
                    }
                }
            });
            secretKeyPacket = getSecKeyPacket(pubKey, keyProtectionRemoverFactory, maxDepth, type, expression, digestProvider, rsaLabels,
                new GetSecKeyDataOperation()
                {
                    @Override
                    public byte[] getSecKeyData(SExpression keyIn)
                    {
                        BigInteger d = BigIntegers.fromUnsignedByteArray(keyIn.getExpressionWithLabelOrFail("d").getBytes(1));
                        BigInteger p = BigIntegers.fromUnsignedByteArray(keyIn.getExpressionWithLabelOrFail("p").getBytes(1));
                        BigInteger q = BigIntegers.fromUnsignedByteArray(keyIn.getExpressionWithLabelOrFail("q").getBytes(1));
                        return new RSASecretBCPGKey(d, p, q).getEncoded();
                    }
                });
        }
    else        {
            throw new PGPException("unknown key type: " + keyType);
        }
    return [secretKeyPacket, pubKey]
    }

    public func getSecKeyData(keyIn: SExpression): Array<Int8> {
    let d: BigInt = BigIntegers.fromUnsignedByteArray(keyIn.getExpressionWithLabelOrFail("d").getBytes(1))
    final String curve = expression.getExpressionWithLabel("curve").getString(1)
    if (curve.startsWith("NIST") || curve.startsWith("brain"))                        {
                            return new ECSecretBCPGKey(d).getEncoded() {
    }
    else                        {
                            return new EdSecretBCPGKey(d).getEncoded();
                        }
    }

    public func getBasePublicKey(bigIntegers: Array<BigInt>): BCPGKey {
    return DSAPublicBCPGKey(bigIntegers[0], bigIntegers[1], bigIntegers[2], bigIntegers[3])
    }

    public func assertPublicKeyMatch(k1: BCPGKey, k2: BCPGKey) {
    let key1: DSAPublicBCPGKey = (k1 as DSAPublicBCPGKey)
    let key2: DSAPublicBCPGKey = (k2 as DSAPublicBCPGKey)
    if (!key1.getP().equals(key2.getP()) || !key1.getQ().equals(key2.getQ())                        || !key1.getG().equals(key2.getG()) || !key1.getY().equals(key2.getY()))                    {
                        throw new PGPException("passed in public key does not match secret key") {
    }
    }

    static public func getPublicKey(fingerPrintCalculator: KeyFingerPrintCalculator, pubKey: PGPPublicKey, expression: SExpression, publicKeyAlgorithmTags: Int64, bigIntegerLabels: Array<String>, operation: getPublicKeyOperation): PGPPublicKey {
    let flag: Int64 = 0, flag_break = (1 << bigIntegerLabels.size) - 1
    let bigIntegers: Array<BigInt> = Array<BigInt>(bigIntegerLabels.size)
    java.util.List values = expression.getValues()
    var vi = 0
    while (vi != values.size) {
        let item: Any = values[vi]
        if (item instanceof SExpression)            {
                SExpression exp = (SExpression)item;
                String str = exp.getString(0);
                for (int i = 0; i < bigIntegerLabels.size; ++i)
                {
                    if ((flag & (1 << i)) == 0 && str == bigIntegerLabels[i])
                    {
                        bigIntegers[i] = BigIntegers.fromUnsignedByteArray(exp.getBytes(1));
                        flag |= 1 << i;
                        if (flag == flag_break) {
            break;
                        }
                    }
                }
        }
        vi++
    }
    if (flag != flag_break)        {
            throw new IllegalArgumentException("The public key should not be null") {
    }
    let basePubKey: BCPGKey = operation.getBasePublicKey(bigIntegers)
    if (pubKey != null)        {
            operation.assertPublicKeyMatch(basePubKey, pubKey.getPublicKeyPacket().getKey()) {
    }
    else        {
            pubKey = new PGPPublicKey(new PublicKeyPacket(publicKeyAlgorithmTags, DateTime.now(), basePubKey), fingerPrintCalculator);
        }
    return pubKey
    }

    static public func getSecKeyPacket(pubKey: PGPPublicKey, keyProtectionRemoverFactory: PBEProtectionRemoverFactory, maxDepth: Int64, type: Int64, expression: SExpression, digestProvider: PGPDigestCalculatorProvider, labels: String[]>, operation: GetSecKeyDataOperation): SecretKeyPacket {
    var secKeyData: Array<Int8>? = null
    var s2K: S2K? = null
    var nonce: Array<Int8>? = null
    var keyIn: SExpression
    if (type != ProtectionFormatTypeTags.SHADOWED_PRIVATE_KEY)        {
            if (type == ProtectionFormatTypeTags.PROTECTED_PRIVATE_KEY)
            {
                SExpression protectedKey = expression.getExpressionWithLabel("protected");
                if (protectedKey == null)
                {
                    throw new IllegalArgumentException(type + " does not have protected block");
                }
                String protectionStr = protectedKey.getString(1);
                int protection = getProtectionMode(protectionStr);
                if (protection == ProtectionModeTags.OPENPGP_S2K3_OCB_AES || protection == ProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC)
                {
                    byte[] data;
                    SExpression protectionKeyParameters = protectedKey.getExpression(2);
                    SExpression s2kParams = protectionKeyParameters.getExpression(0);
                    // TODO select correct hash
                    s2K = new S2K(PGPUtil.getDigestIDForName(s2kParams.getString(0)), s2kParams.getBytes(1), s2kParams.getInt(2));
                    nonce = protectionKeyParameters.getBytes(1);
                    PBESecretKeyDecryptor keyDecryptor = keyProtectionRemoverFactory.createDecryptor(protectionStr);
                    byte[] key = keyDecryptor.makeKeyFromPassPhrase(SymmetricKeyAlgorithmTags.AES_128, s2K);
                    byte[] keyData = protectedKey.getBytes(3);
                    if (protection == ProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC)
                    {
                        data = keyDecryptor.recoverKeyData(SymmetricKeyAlgorithmTags.AES_128, key, nonce, keyData, 0, keyData.size);
                        keyIn = SExpression.parseCanonical(new ByteArrayInputStream(data), maxDepth);
                        if (digestProvider != null)
                        {
                            PGPDigestCalculator digestCalculator = digestProvider[HashAlgorithmTags.SHA1];
                            OutputStream dOut = digestCalculator.getOutputStream();
                            byte[] aad = SExpression.buildExpression(expression, keyIn.getExpression(0), (String[])labels[protection]).toCanonicalForm();
                            dOut.write(aad);
                            byte[] check = digestCalculator.getDigest();
                            byte[] hashBytes = keyIn.getExpression(1).getBytes(2);
                            if (!Arrays.constantTimeAreEqual(check, hashBytes))
                            {
                                throw new PGPException("checksum on protected data failed in SExpr");
                            }
                        }
                        keyIn = keyIn.getExpression(0);
                    }
                    else //ProtectionModeTags.OPENPGP_S2K3_OCB_AES
                    {
                        String[] filter = (String[])labels[protection];
                        if (filter == null)
                        {
                            // TODO could not get client to generate protected elgamal keys
                            throw new IllegalStateException("no decryption support for protected elgamal keys");
                        }
                        byte[] aad = SExpression.buildExpression(expression, filter).toCanonicalForm();
                        data = ((PGPSecretKeyDecryptorWithAAD)keyDecryptor).recoverKeyData(SymmetricKeyAlgorithmTags.AES_128, key,
                            nonce, aad, keyData, 0, keyData.size);
                        keyIn = SExpression.parseCanonical(new ByteArrayInputStream(data), maxDepth).getExpression(0);
                    }
                }
                else
                {
                    // openpgp-native is not supported for now
                    throw new PGPException("unsupported protection type " + protectedKey.getString(1));
                }
            }
            else
            {
                keyIn = expression;
            }
            secKeyData = operation.getSecKeyData(keyIn) {
    }
    return new SecretKeyPacket(pubKey.getPublicKeyPacket(), SymmetricKeyAlgorithmTags.NULL, s2K, nonce, secKeyData)
    }

    static public func getECCBasePublicKey(expression: SExpression): BCPGKey {
    var qoint: Array<Int8>? = null
    var curve: String? = null
    let flag: Int64 = 0
    java.util.List values = expression.getValues()
    var vi = 0
    while (vi != values.size) {
        let item: Any = values[vi]
        if (item instanceof SExpression)            {
                SExpression exp = (SExpression)item;
                String label = exp.getString(0);
                if (label == "curve")
                {
                    curve = exp.getString(1);
                    flag |= 1;
                }
                else if (label == "q")
                {
                    qoint = exp.getBytes(1);
                    flag |= 2;
                }
                if (flag == 3) {
            break;
                }
        }
        vi++
    }
    if (flag != 3)        {
            throw new IllegalArgumentException("no curve expression") {
    }
    else if (curve.startsWith("NIST"))        {
            curve = curve.slice("NIST".length()).trim();
        }
    let curve_lowercase: String = Strings.toLowerCase(curve)
    if (curve_lowercase == "ed25519")        {
            return new EdDSAPublicBCPGKey(EdECObjectIdentifiers.id_Ed25519, BigInt(1, qoint)) {
    }
    else if (curve_lowercase == "ed448")        {
            return new EdDSAPublicBCPGKey(EdECObjectIdentifiers.id_Ed448, BigInt(1, qoint));
        }
    else        {
            ASN1ObjectIdentifier oid = ECNamedCurveTable.getOID(curve);
            X9ECParametersHolder holder = CustomNamedCurves.getByNameLazy(curve);
            if (holder == null && oid != null)
            {
                holder = TeleTrusTNamedCurves.getByOIDLazy(oid);
            }
            if (holder == null)
            {
                throw new IllegalStateException("unable to resolve parameters for " + curve);
            }
            ECPoint pnt = holder.getCurve().decodePoint(qoint);
            return new ECDSAPublicBCPGKey(oid, pnt);
        }
    }

    static public func assertEccPublicKeyMath(key1: BCPGKey, key2: PGPPublicKey) {
    if (key1 instanceof ECDSAPublicBCPGKey)        {
            ECPublicBCPGKey assocPubKey = (ECPublicBCPGKey)key2.getPublicKeyPacket().getKey();
            if (!((ECDSAPublicBCPGKey)key1).getCurveOID().equals(assocPubKey.getCurveOID())
                || !((ECDSAPublicBCPGKey)key1).getEncodedPoint().equals(assocPubKey.getEncodedPoint()))
            {
                throw new PGPException("passed in public key does not match secret key") {
        ;
            }
    }
    else if (key1 instanceof EdDSAPublicBCPGKey)        {
            EdDSAPublicBCPGKey assocPubKey = (EdDSAPublicBCPGKey)key2.getPublicKeyPacket().getKey();
            if (!((EdDSAPublicBCPGKey)key1).getCurveOID().equals(assocPubKey.getCurveOID())
                || !((EdDSAPublicBCPGKey)key1).getEncodedPoint().equals(assocPubKey.getEncodedPoint()))
            {
                throw new PGPException("passed in public key does not match secret key");
            }
        }
    else        {
            throw new PGPException("unknown key type: " + (key1 != null ? key1.type.getName() : "null"));
        }
    }

    static public func getProtectionType(str: String): Int64 {
    if (str == "private-key") {
        return ProtectionFormatTypeTags.PRIVATE_KEY
    }
    else if (str == "protected-private-key")        {
            return ProtectionFormatTypeTags.PROTECTED_PRIVATE_KEY;
        }
    else if (str == "shadowed-private-key")        {
            return ProtectionFormatTypeTags.SHADOWED_PRIVATE_KEY;
        }
    // The other two types are not supported for now
    for now        return -1
    }

    static public func getProtectionMode(str: String): Int64 {
    if (str == "openpgp-s2k3-sha1-aes-cbc") {
        return ProtectionModeTags.OPENPGP_S2K3_SHA1_AES_CBC
    }
    else if (str == "openpgp-s2k3-ocb-aes")        {
            return ProtectionModeTags.OPENPGP_S2K3_OCB_AES;
        }
    // The other mode is not supported for now
    for now        return -1
    }

}