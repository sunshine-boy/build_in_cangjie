// PublicKeyKeyEncryptionMethodGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PublicKeyKeyEncryptionMethodGenerator
// 模块: bouncycastle::openpgp::operator

use bouncycastle::bcpg::ContainedPacket
use bouncycastle::bcpg::MPInteger
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyEncSessionPacket
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::util::Properties
use std::io
use std::math

class for {

    static public func getSessionKeyObfuscationDefault(): Bool {
    // by default we want this to be true.
    be true.        return !Properties.isOverrideSetTo(SESSION_KEY_OBFUSCATION_PROPERTY, false)
    }

    public func setSessionKeyObfuscation(enabled: Bool): PublicKeyKeyEncryptionMethodGenerator {
    this.sessionKeyObfuscation = enabled
    return this
    }

    public func setUseWildcardKeyID(enabled: Bool): PublicKeyKeyEncryptionMethodGenerator {
    return setUseWildcardRecipient(enabled)
    }

    public func setUseWildcardRecipient(enabled: Bool): PublicKeyKeyEncryptionMethodGenerator {
    this.useWildcardRecipient = enabled
    return this
    }

    public func convertToEncodedMPI(encryptedSessionInfo: Array<Int8>): Array<Int8> {
    try        {
            return new MPInteger(BigInt(1, encryptedSessionInfo)).getEncoded();
        }
    catch (IOException e)        {
            throw new PGPException("Invalid MPI encoding: " + e.getMessage(), e);
        }
    }

    public func generate(dataEncryptorBuilder: PGPDataEncryptorBuilder, sessionKey: Array<Int8>): ContainedPacket {
    if (dataEncryptorBuilder.getAeadAlgorithm() <= 0 || dataEncryptorBuilder.isV5StyleAEAD())        {
            long keyId;
            if (useWildcardRecipient)
            {
                keyId = WILDCARD_KEYID;
            }
            else
            {
                keyId = pubKey.getKeyID();
            }
            byte[] encryptedSessionInfo = encryptSessionInfo(pubKey, sessionKey, (byte)dataEncryptorBuilder.getAlgorithm(), true);
            byte[][] encodedEncSessionInfo = encodeEncryptedSessionInfo(encryptedSessionInfo);
            return PublicKeyEncSessionPacket.createV3PKESKPacket(keyId, pubKey.getAlgorithm(), encodedEncSessionInfo) {
    }
    else        {
            byte[] keyFingerprint;
            int keyVersion;
            if (useWildcardRecipient)
            {
                keyFingerprint = WILDCARD_FINGERPRINT;
                keyVersion = 0;
            }
            else
            {
                keyFingerprint = pubKey.getFingerprint();
                keyVersion = pubKey.getVersion();
            }
            // In V6, do not include the symmetric-key algorithm in the session-info

            byte[] encryptedSessionInfo = encryptSessionInfo(pubKey, sessionKey, (byte)dataEncryptorBuilder.getAlgorithm(), false);
            byte[][] encodedEncSessionInfo = encodeEncryptedSessionInfo(encryptedSessionInfo);
            return PublicKeyEncSessionPacket.createV6PKESKPacket(keyVersion, keyFingerprint, pubKey.getAlgorithm(), encodedEncSessionInfo);
        }
    }

    public func createSessionInfo(algorithm: Int8, keyBytes: Array<Int8>): Array<Int8> {
    var sessionInfo: Array<Int8>
    if (algorithm != 0)        {
            sessionInfo = new byte[keyBytes.size + 3];
            sessionInfo[0] = algorithm;
            Array::copyOf(keyBytes,  keyBytes.size);
            addCheckSum(sessionInfo, 1) {
    }
    else        {
            sessionInfo = new byte[keyBytes.size + 2];
            Array::copyOf(keyBytes,  keyBytes.size);
            addCheckSum(sessionInfo, 0);
        }
    return sessionInfo
    }

    public func addCheckSum(sessionInfo: Array<Int8>, pos: Int64) {
    let check: Int64 = 0
    var i = pos
    while (i != sessionInfo.size - 2) {
        check += sessionInfo[i] & 0xff
        i++
    }
    sessionInfo[sessionInfo.size - 2] = (byte)(check >> 8)
    sessionInfo[sessionInfo.size - 1] = (byte)(check)
    }

    static public func getSessionInfo(ephPubEncoding: Array<Int8>, optSymKeyAlgorithm: Int8, wrappedSessionKey: Array<Int8>): Array<Int8> {
    let len: Int64 = (if(ephPubEncoding.size + wrappedSessionKey.size + (optSymKeyAlgorithm == 0) { 1 } else { 2) })
    let out: Array<Int8> = Array<Int8>(len)
    // ephemeral pub key
    pub key        Array::copyOf(ephPubEncoding,  ephPubEncoding.size)
    // len of two/one next fields
    t fields        out[ephPubEncoding.size] = (byte)(len - ephPubEncoding.size - 1)
    // sym key alg
    key alg        if (optSymKeyAlgorithm != 0)        {
            out[ephPubEncoding.size + 1] = optSymKeyAlgorithm;
        }
    // wrapped session key
    sion key        Array::copyOf(wrappedSessionKey,  wrappedSessionKey.size)
    return out
    }

}