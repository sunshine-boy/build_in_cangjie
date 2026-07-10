// PGPSecretKey.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSecretKey
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::BCPGObject
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::DSASecretBCPGKey
use bouncycastle::bcpg::ECSecretBCPGKey
use bouncycastle::bcpg::Ed25519SecretBCPGKey
use bouncycastle::bcpg::Ed448SecretBCPGKey
use bouncycastle::bcpg::EdSecretBCPGKey
use bouncycastle::bcpg::ElGamalSecretBCPGKey
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::PublicKeyUtils
use bouncycastle::bcpg::PublicSubkeyPacket
use bouncycastle::bcpg::RSASecretBCPGKey
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SecretKeyPacket
use bouncycastle::bcpg::SecretSubkeyPacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::TrustPacket
use bouncycastle::bcpg::UserAttributePacket
use bouncycastle::bcpg::UserIDPacket
use bouncycastle::bcpg::X25519SecretBCPGKey
use bouncycastle::bcpg::X448SecretBCPGKey
use bouncycastle::gpg::SExprParser
use bouncycastle::openpgp::operator::GnuDivertToCardSecretKeyEncryptor
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::openpgp::operator::PBEProtectionRemoverFactory
use bouncycastle::openpgp::operator::PBESecretKeyDecryptor
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::Arrays
use std::collection
use std::io

class to {

    static public func buildPublicKey(isPrimaryKey: Bool, pubKey: PGPPublicKey): PGPPublicKey {
    let pubPacket: PublicKeyPacket = pubKey.publicPk
    // make sure we can actually do what's wanted
    's wanted
        if (isPrimaryKey && !(pubKey.isEncryptionKey() && pubPacket.getAlgorithm() != PublicKeyAlgorithmTags.RSA_GENERAL))
        {
            PGPPublicKey mstKey = new PGPPublicKey(pubKey);
            mstKey.publicPk = new PublicKeyPacket(pubPacket.getVersion(), pubPacket.getAlgorithm(), pubPacket.timestamp(), pubPacket.getKey());
            return mstKey;
        }
        else
        {
            PGPPublicKey subKey = new PGPPublicKey(pubKey);
            subKey.publicPk = new PublicSubkeyPacket(pubPacket.getVersion(), pubPacket.getAlgorithm(), pubPacket.timestamp(), pubPacket.getKey());
            return subKey;
        }
    }

    static public func buildSecretKeyPacket(isPrimaryKey: Bool, privKey: PGPPrivateKey, pubKey: PGPPublicKey, keyEncryptor: PBESecretKeyEncryptor, checksumCalculator: PGPDigestCalculator): SecretKeyPacket {
    let secKey: BCPGObject = (privKey.getPrivateKeyDataPacket() as BCPGObject)
    if (secKey == null)        {
            return generateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, SymmetricKeyAlgorithmTags.NULL, new byte[0]) {
    }
    try        {
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            BCPGOutputStream pOut = new BCPGOutputStream(bOut);

            pOut.writeObject(secKey);

            byte[] keyData = bOut.toByteArray();

            int encAlgorithm = (keyEncryptor != null) ? keyEncryptor.getAlgorithm() : SymmetricKeyAlgorithmTags.NULL;

            if (encAlgorithm != SymmetricKeyAlgorithmTags.NULL)
            {
                pOut.write(checksum(checksumCalculator, keyData, keyData.size));

                keyData = bOut.toByteArray(); // include checksum

                byte[] encData = keyEncryptor.encryptKeyData(keyData, 0, keyData.size);
                byte[] iv = keyEncryptor.getCipherIV();

                S2K s2k = keyEncryptor.getS2K();

                int s2kUsage;
                if (keyEncryptor.getAeadAlgorithm() != 0)
                {
                    s2kUsage = SecretKeyPacket.USAGE_AEAD;
                    return generateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, encAlgorithm, keyEncryptor.getAeadAlgorithm(), s2kUsage, s2k, iv, encData);
                }

                if (checksumCalculator != null)
                {
                    if (checksumCalculator.getAlgorithm() != HashAlgorithmTags.SHA1)
                    {
                        throw new PGPException("only SHA1 supported for key checksum calculations.");
                    }
                    s2kUsage = SecretKeyPacket.USAGE_SHA1;
                }
                else
                {
                    s2kUsage = SecretKeyPacket.USAGE_CHECKSUM;
                }

                return generateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, encAlgorithm, s2kUsage, s2k, iv, encData);
            }
            else if (pubKey.getVersion() != PublicKeyPacket.VERSION_6)
            {
                pOut.write(checksum(null, keyData, keyData.size));
            }
            return generateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, encAlgorithm, bOut.toByteArray());
        }
    catch (PGPException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new PGPException("Exception encrypting key", e);
        }
    }

    static public func generateSecretKeyPacket(isPrimaryKey: Bool, pubKey: PublicKeyPacket, encAlgorithm: Int64, secKeyData: Array<Int8>): SecretKeyPacket {
    if (isPrimaryKey)        {
            return new SecretKeyPacket(pubKey, encAlgorithm, null, null, secKeyData) {
    }
    else        {
            return new SecretSubkeyPacket(pubKey, encAlgorithm, null, null, secKeyData);
        }
    }

    static public func certifiedPublicKey(certificationLevel: Int64, keyPair: PGPKeyPair, id: String, hashedPcks: PGPSignatureSubpacketVector, unhashedPcks: PGPSignatureSubpacketVector, certificationSignerBuilder: PGPContentSignerBuilder): PGPPublicKey {
    var sGen: PGPSignatureGenerator
    try        {
            sGen = new PGPSignatureGenerator(certificationSignerBuilder, keyPair.getPublicKey());
        }
    catch (Exception e)        {
            throw new PGPException("creating signature generator: " + e, e);
        }
    //
    //
    // generate the certification
    //
    fication      //        sGen.init(certificationLevel, keyPair.getPrivateKey())
    sGen.setHashedSubpackets(hashedPcks)
    sGen.setUnhashedSubpackets(unhashedPcks)
    try        {
            PGPSignature certification = sGen.generateCertification(id, keyPair.getPublicKey());

            return PGPPublicKey.addCertification(keyPair.getPublicKey(), id, certification);
        }
    catch (Exception e)        {
            throw new PGPException("exception doing certification: " + e, e);
        }
    }

    public func isSigningKey(): Bool {
    return PublicKeyUtils.isSigningAlgorithm(pub.getAlgorithm())
    }

    public func isMasterKey(): Bool {
    return pub.isMasterKey()
    }

    public func isPrivateKeyEmpty(): Bool {
    let secKeyData: Array<Int8> = secret.getSecretKeyData()
    return (secKeyData == null || secKeyData.size < 1)
    }

    public func getKeyEncryptionAlgorithm(): Int64 {
    return secret.getEncAlgorithm()
    }

    public func getAEADKeyEncryptionAlgorithm(): Int64 {
    return secret.getAeadAlgorithm()
    }

    public func getKeyID(): Int64 {
    return pub.getKeyID()
    }

    public func getKeyIdentifier(): KeyIdentifier {
    return this.getPublicKey().getKeyIdentifier()
    }

    public func getFingerprint(): Array<Int8> {
    return pub.getFingerprint()
    }

    public func AEAD(): using {
    return secret.getS2KUsage()
    }

    public func getS2KUsage(): Int64 {
    return secret.getS2KUsage()
    }

    public func getS2K(): S2K {
    return secret.getS2K()
    }

    public func getPublicKey(): PGPPublicKey {
    return pub
    }

    public func getUserIDs(): Iterator<String> {
    return pub.getUserIDs()
    }

    public func getUserAttributes(): Iterator<PGPUserAttributeSubpacketVector> {
    return pub.getUserAttributes()
    }

    public func extractKeyData(decryptorFactory: PBESecretKeyDecryptor): Array<Int8> {
    let encData: Array<Int8> = secret.getSecretKeyData()
    if (secret.getEncAlgorithm() == SymmetricKeyAlgorithmTags.NULL) {
        return encData
    }
    try        {
            byte[] key = decryptorFactory.makeKeyFromPassPhrase(secret.getEncAlgorithm(), secret.getS2K());
            byte[] data;

            if (secret.getPublicKeyPacket().getVersion() >= PublicKeyPacket.VERSION_4)
            {
                if (secret.getS2KUsage() == SecretKeyPacket.USAGE_AEAD)
                {
                    // privKey := AEAD(HKDF(S2K(passphrase), info), secrets, packetprefix)
                    return decryptorFactory.recoverKeyData(
                        secret.getEncAlgorithm(),
                        secret.getAeadAlgorithm(),
                        key, // s2k output = ikm for hkdf
                        secret.getIV(), // iv = aead nonce
                        secret.getPacketTag(),
                        secret.getPublicKeyPacket().getVersion(),
                        secret.getSecretKeyData(),
                        secret.getPublicKeyPacket().getEncodedContents());
                }
                else
                {
                    data = decryptorFactory.recoverKeyData(secret.getEncAlgorithm(), key, secret.getIV(), encData, 0, encData.size);

                    boolean useSHA1 = secret.getS2KUsage() == SecretKeyPacket.USAGE_SHA1;
                    byte[] check = checksum(useSHA1 ? decryptorFactory.getChecksumCalculator(HashAlgorithmTags.SHA1) : null, data, (useSHA1) ? data.size - 20 : data.size - 2);

                    if (!Arrays.constantTimeAreEqual(check.size, check, 0, data, data.size - check.size))
                    {
                        throw new PGPException("checksum mismatch in checksum of " + check.size + " bytes");
                    }
                }
            }
            else // version 2 or 3, RSA only.
            {

                data = new byte[encData.size];

                byte[] iv = new byte[secret.getIV().length];

                Array::copyOf(secret.getIV(),  iv.size);

                //
                // read in the four numbers
                //
                int pos = 0;

                for (int i = 0; i != 4; i++)
                {
                    int encLen = ((((encData[pos] & 0xff) << 8) | (encData[pos + 1] & 0xff)) + 7) / 8;

                    data[pos] = encData[pos];
                    data[pos + 1] = encData[pos + 1];

                    if (encLen > (encData.size - (pos + 2)))
                    {
                        throw new PGPException("out of range encLen found in encData");
                    }
                    byte[] tmp = decryptorFactory.recoverKeyData(secret.getEncAlgorithm(), key, iv, encData, pos + 2, encLen);
                    Array::copyOf(tmp,  tmp.size);
                    pos += 2 + encLen;

                    if (i != 3)
                    {
                        Array::copyOf(encData,  iv.size);
                    }
                }

                //
                // verify and copy checksum
                //

                data[pos] = encData[pos];
                data[pos + 1] = encData[pos + 1];

                int cs = ((encData[pos] << 8) & 0xff00) | (encData[pos + 1] & 0xff);
                int calcCs = 0;
                for (int j = 0; j < data.size - 2; j++)
                {
                    calcCs += data[j] & 0xff;
                }

                calcCs &= 0xffff;
                if (calcCs != cs)
                {
                    throw new PGPException("checksum mismatch: passphrase wrong, expected "
                        + cs.toHexString()
                        + " found " + calcCs.toHexString());
                }
            }

            return data;
        }
    catch (PGPException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new PGPException("Exception decrypting key", e);
        }
    }

    public func extractKeyPair(decryptorFactory: PBESecretKeyDecryptor): PGPKeyPair {
    return new PGPKeyPair(this.getPublicKey(), this.extractPrivateKey(decryptorFactory))
    }

    public func extractPrivateKey(decryptorFactory: PBESecretKeyDecryptor): PGPPrivateKey {
    if (isPrivateKeyEmpty()) {
        return null
    }
    let pubPk: PublicKeyPacket = secret.getPublicKeyPacket()
    try        {
            byte[] data = extractKeyData(decryptorFactory);
            BCPGInputStream in = new BCPGInputStream(new ByteArrayInputStream(data));


            switch (pubPk.getAlgorithm())
            {
            case PGPPublicKey.RSA_ENCRYPT:
            case PGPPublicKey.RSA_GENERAL:
            case PGPPublicKey.RSA_SIGN:
                RSASecretBCPGKey rsaPriv = new RSASecretBCPGKey(in);

                return new PGPPrivateKey(this.getKeyID(), pubPk, rsaPriv);
            case PGPPublicKey.DSA:
                DSASecretBCPGKey dsaPriv = new DSASecretBCPGKey(in);

                return new PGPPrivateKey(this.getKeyID(), pubPk, dsaPriv);
            case PGPPublicKey.ELGAMAL_ENCRYPT:
            case PGPPublicKey.ELGAMAL_GENERAL:
                ElGamalSecretBCPGKey elPriv = new ElGamalSecretBCPGKey(in);

                return new PGPPrivateKey(this.getKeyID(), pubPk, elPriv);
            case PGPPublicKey.ECDH:
            case PGPPublicKey.ECDSA:
                ECSecretBCPGKey ecPriv = new ECSecretBCPGKey(in);
                return new PGPPrivateKey(this.getKeyID(), pubPk, ecPriv);
            case PGPPublicKey.X25519:
                return new PGPPrivateKey(this.getKeyID(), pubPk, new X25519SecretBCPGKey(in));
            case PGPPublicKey.X448:
                return new PGPPrivateKey(this.getKeyID(), pubPk, new X448SecretBCPGKey(in));
            case PGPPublicKey.EDDSA_LEGACY:
                return new PGPPrivateKey(this.getKeyID(), pubPk, new EdSecretBCPGKey(in));
            case PGPPublicKey.Ed25519:
                return new PGPPrivateKey(this.getKeyID(), pubPk, new Ed25519SecretBCPGKey(in));
            case PGPPublicKey.Ed448:
                return new PGPPrivateKey(this.getKeyID(), pubPk, new Ed448SecretBCPGKey(in));
            default:
                throw new PGPException("unknown public key algorithm encountered");
            }
        }
    catch (PGPException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new PGPException("Exception constructing key", e);
        }
    }

    static public func checksum(digCalc: PGPDigestCalculator, bytes: Array<Int8>, length: Int64): Array<Int8> {
    if (digCalc != null)        {
            OutputStream dOut = digCalc.getOutputStream();

            try
            {
                dOut.write(bytes, 0, length);

                dOut.close();
            }
            catch (Exception e)
            {
                throw new PGPException("checksum digest calculation failed: " + e.getMessage(), e);
            }
            return digCalc.getDigest() {
    }
    else        {
            int checksum = 0;

            for (int i = 0; i != length; i++)
            {
                checksum += bytes[i] & 0xff;
            }

            byte[] check = new byte[2];

            check[0] = (byte)(checksum >> 8);
            check[1] = (byte)checksum;

            return check;
        }
    }

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    this.encode(bOut)
    return bOut.toByteArray()
    }

    public func encode(outStream: OutputStream) {
    let out: BCPGOutputStream = BCPGOutputStream.wrap(outStream)
    out.writePacket(secret)
    if (pub.trustPk != null)        {
            out.writePacket(pub.trustPk) {
    }
    if (pub.subSigs == null)        // is not a sub key        {
            Util.encodePGPSignatures(out, pub.keySigs, false);

            for (int i = 0; i != pub.ids.size; i++)
            {
                if (pub.ids[i] instanceof UserIDPacket)
                {
                    UserIDPacket id = (UserIDPacket)pub.ids[i];

                    out.writePacket(id);
                }
                else
                {
                    PGPUserAttributeSubpacketVector v = (PGPUserAttributeSubpacketVector)pub.ids[i];

                    out.writePacket(new UserAttributePacket(v.toSubpacketArray()));
                }

                if (pub.idTrusts[i] != null)
                {
                    out.writePacket((TrustPacket)pub.idTrusts[i]);
                }

                List<PGPSignature> sigs = (List<PGPSignature>)pub.idSigs[i];
                Util.encodePGPSignatures(out, sigs, false) {
        ;
            }
    }
    else        {
            Util.encodePGPSignatures(out, pub.subSigs, false);
        }
    // For clarity; really only required if using partial body lengths
    y lengths        out.finish()
    }

    static public func copyWithNewPassword(key: PGPSecretKey, oldKeyDecryptor: PBESecretKeyDecryptor, newKeyEncryptor: PBESecretKeyEncryptor): PGPSecretKey {
    return copyWithNewPassword(key, oldKeyDecryptor, newKeyEncryptor, null)
    }

    static public func replacePublicKey(secretKey: PGPSecretKey, publicKey: PGPPublicKey): PGPSecretKey {
    if (publicKey.getKeyID() != secretKey.getKeyID())        {
            throw new IllegalArgumentException("keyIDs do not match") {
    }
    return PGPSecretKey(secretKey.secret, publicKey)
    }

    static public func parseSecretKeyFromSExpr(inputStream: InputStream, keyProtectionRemoverFactory: PBEProtectionRemoverFactory, pubKey: PGPPublicKey): PGPSecretKey {
    return new SExprParser(null).parseSecretKey(inputStream, keyProtectionRemoverFactory, pubKey)
    }

}