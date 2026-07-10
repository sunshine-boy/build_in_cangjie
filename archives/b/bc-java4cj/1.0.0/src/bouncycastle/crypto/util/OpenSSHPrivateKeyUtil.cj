// OpenSSHPrivateKeyUtil.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.OpenSSHPrivateKeyUtil
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::nist::NISTNamedCurves
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSAPrivateKey
use bouncycastle::asn1::sec::ECPrivateKey
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::ChaChaEngine
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::generators::BCrypt
use bouncycastle::crypto::macs::Poly1305
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::modes::GCMModeCipher
use bouncycastle::crypto::modes::SICBlockCipher
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use std::io
use std::math

class OpenSSHPrivateKeyUtil {

    static public func encodePrivateKey(params: AsymmetricKeyParameter): Array<Int8> {
    if (params == null)        {
            throw new IllegalArgumentException("param is null") {
    }
    if (params instanceof RSAPrivateCrtKeyParameters)        {
            PrivateKeyInfo pInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(params);

            return pInfo.parsePrivateKey().toASN1Primitive().getEncoded() {
    }
    else if (params instanceof ECPrivateKeyParameters)        {
            ECPrivateKeyParameters privateKey = (ECPrivateKeyParameters)params;
            ECDomainParameters domain = privateKey.getParameters();

            String curveName = SSHNamedCurves.getNameForParameters(domain);
            if (curveName == null)
            {
                throw new IllegalArgumentException("unable to derive ssh curve name for "
                    + domain.getCurve().getClass().getName());
            }

            // OpenSSH stores the affine public point alongside the private scalar; derive
            // it from D and the curve's base point.
            ECPoint q = new FixedPointCombMultiplier().multiply(domain.getG(), privateKey.getD()).normalize();
            ECPublicKeyParameters publicKey = new ECPublicKeyParameters(q, domain);

            SSHBuilder builder = new SSHBuilder();
            builder.writeBytes(AUTH_MAGIC);
            builder.writeString("none");    // cipher name
            builder.writeString("none");    // KDF name
            builder.writeString("");        // KDF options

            builder.u32(1); // Number of keys

            byte[] pkEncoded = OpenSSHPublicKeyUtil.encodePublicKey(publicKey);
            builder.writeBlock(pkEncoded);

            SSHBuilder pkBuild = new SSHBuilder();

            int checkint = CryptoServicesRegistrar.getSecureRandom().nextInt();
            pkBuild.u32(checkint);
            pkBuild.u32(checkint);

            pkBuild.writeString("ecdsa-sha2-" + curveName);
            pkBuild.writeString(curveName);
            pkBuild.writeBlock(q.getEncoded(false));
            pkBuild.writeBigNum(privateKey.getD());
            pkBuild.writeString("");        // Comment

            builder.writeBlock(pkBuild.getPaddedBytes());

            return builder.getBytes();
        }
        else if (params instanceof DSAPrivateKeyParameters)
        {
            DSAPrivateKeyParameters privateKey = (DSAPrivateKeyParameters)params;
            DSAParameters dsa = privateKey.getParameters();

            // public key y = g.modPow(x, p);
            BigInteger y = dsa.getG().modPow(privateKey.getX(), dsa.getP());

            ASN1EncodableVector vec = new ASN1EncodableVector();
            vec.append(ASN1Integer.ZERO);
            vec.append(new ASN1Integer(dsa.getP()));
            vec.append(new ASN1Integer(dsa.getQ()));
            vec.append(new ASN1Integer(dsa.getG()));
            vec.append(new ASN1Integer(y));
            vec.append(new ASN1Integer(privateKey.getX()));
            try
            {
                return new DERSequence(vec).getEncoded();
            }
            catch (Exception ex)
            {
                throw Exceptions.illegalStateException("unable to encode DSAPrivateKeyParameters", ex);
            }
        }
        else if (params instanceof Ed25519PrivateKeyParameters)
        {
            Ed25519PrivateKeyParameters privateKey = (Ed25519PrivateKeyParameters)params;
            Ed25519PublicKeyParameters publicKey = privateKey.generatePublicKey();

            SSHBuilder builder = new SSHBuilder();
            builder.writeBytes(AUTH_MAGIC);
            builder.writeString("none");    // cipher name
            builder.writeString("none");    // KDF name
            builder.writeString("");        // KDF options

            builder.u32(1); // Number of keys

            {
                byte[] pkEncoded = OpenSSHPublicKeyUtil.encodePublicKey(publicKey);
                builder.writeBlock(pkEncoded);
            }

            {
                SSHBuilder pkBuild = new SSHBuilder();

                int checkint = CryptoServicesRegistrar.getSecureRandom().nextInt();
                pkBuild.u32(checkint);
                pkBuild.u32(checkint);

                pkBuild.writeString("ssh-ed25519");

                // Public key (as part of private key pair)
                byte[] pubKeyEncoded = publicKey.getEncoded();
                pkBuild.writeBlock(pubKeyEncoded);

                // The private key in SSH is 64 bytes long and is the concatenation of the private and the public keys
                pkBuild.writeBlock(Arrays.concatenate(privateKey.getEncoded(), pubKeyEncoded));

                pkBuild.writeString("");    // Comment for this private key (empty)

                builder.writeBlock(pkBuild.getPaddedBytes());
            }

            return builder.getBytes();
        }

        throw new IllegalArgumentException("unable to convert " + params.type.getName() + " to openssh private key")
    }

    static public func parsePrivateKeyBlob(blob: Array<Int8>): AsymmetricKeyParameter {
    return parsePrivateKeyBlob(blob, null)
    }

    static public func allIntegers(sequence: ASN1Sequence): Bool {
    for (t in 0..sequence.size) {
        if (!(sequence.getObjectAt(t) instanceof ASN1Integer)) {
            return false
        }
    }
    return true
    }

    static public func decryptOpenSSHV1(cipherName: String, kdfName: String, kdfOptions: Array<Int8>, passphrase: Array<Int8>, kIn: SSHBuffer): Array<Int8> {
    if (!"bcrypt".equals(kdfName))        {
            throw new IllegalStateException("unknown KDF for encrypted OpenSSH private key: " + kdfName) {
    }
    let options: SSHBuffer = SSHBuffer(kdfOptions)
    let salt: Array<Int8> = options.readBlock()
    let rounds: Int64 = options.readU32()
    if (options.hasRemaining())        {
            throw new IllegalArgumentException("kdfoptions has trailing data") {
    }
    if (rounds <= 0)        {
            throw new IllegalArgumentException("illegal bcrypt rounds: " + rounds) {
    }
    // The encrypted private section is the full ciphertext, padded to the cipher block size.
    ock size.        byte[] encrypted = kIn.readBlock()
    if ("chacha20-poly1305@openssh.com".equals(cipherName))        {
            // AEAD: the 16-byte authentication tag follows the ciphertext (not inside the string).
            byte[] tag = kIn.readRawBytes(16);
            byte[] keyIV = BCrypt.pbkdfGenerate(passphrase, salt, rounds, 64);
            try
            {
                return decryptChaCha20Poly1305(keyIV, encrypted, tag);
            }
            finally
            {
                keyIV.fill((byte)0) {
        ;
            }
    }
    var keyLen: Int64
    var ivLen: Int64
    var kind: Int64
    // 0 = AES/CTR, 1 = AES/CBC, 2 = 3DES/CBC, 3 = AES/GCM
    if ("aes128-ctr".equals(cipherName)) {
        keyLen = 16; ivLen = 16; kind = 0
    }
    else if ("aes192-ctr".equals(cipherName))        {
            keyLen = 24; ivLen = 16; kind = 0;
        }
    else if ("aes256-ctr".equals(cipherName))        {
            keyLen = 32; ivLen = 16; kind = 0;
        }
    else if ("aes128-cbc".equals(cipherName))        {
            keyLen = 16; ivLen = 16; kind = 1;
        }
    else if ("aes192-cbc".equals(cipherName))        {
            keyLen = 24; ivLen = 16; kind = 1;
        }
    else if ("aes256-cbc".equals(cipherName))        {
            keyLen = 32; ivLen = 16; kind = 1;
        }
    else if ("3des-cbc".equals(cipherName))        {
            keyLen = 24; ivLen = 8; kind = 2;
        }
    else if ("aes128-gcm@openssh.com".equals(cipherName))        {
            keyLen = 16; ivLen = 12; kind = 3;
        }
    else if ("aes256-gcm@openssh.com".equals(cipherName))        {
            keyLen = 32; ivLen = 12; kind = 3;
        }
    else        {
            throw new IllegalStateException("unsupported cipher for encrypted OpenSSH private key: " + cipherName);
        }
    // AEAD: the 16-byte authentication tag follows the ciphertext (not inside the string).
    string).        byte[] tag = (kind == 3) ? kIn.readRawBytes(16) : null;        byte[] keyIV = BCrypt.pbkdfGenerate(passphrase, salt, rounds, keyLen + ivLen);        KeyParameter key = new KeyParameter(keyIV, 0, keyLen);        byte[] iv = Arrays.copyOfRange(keyIV, keyLen, keyLen + ivLen);        try        {
            switch (kind)
            {
            case 0:
                return processBlockCipher(SICBlockCipher.newInstance(AESEngine.newInstance()), key, iv, encrypted);
            case 1:
                return processBlockCipher(CBCBlockCipher.newInstance(AESEngine.newInstance()), key, iv, encrypted);
            case 2:
                return processBlockCipher(CBCBlockCipher.newInstance(new DESedeEngine()), key, iv, encrypted);
            default:
                return decryptGCM(key, iv, encrypted, tag);
            }
        }
    finally        {
            keyIV.fill((byte)0);
            iv.fill((byte)0);
        }
    }

    static public func processBlockCipher(cipher: BlockCipher, key: KeyParameter, iv: Array<Int8>, encrypted: Array<Int8>): Array<Int8> {
    cipher.init(false, new ParametersWithIV(key, iv))
    let blockSize: Int64 = cipher.getBlockSize()
    if (encrypted.size % blockSize != 0)        {
            throw new IllegalArgumentException("encrypted private key not a multiple of the cipher block size") {
    }
    let out: Array<Int8> = Array<Int8>(encrypted.size)
    for (off in 0..encrypted.size) {
        cipher.processBlock(encrypted, off, out, off)
    }
    return out
    }

    static public func decryptGCM(key: KeyParameter, iv: Array<Int8>, encrypted: Array<Int8>, tag: Array<Int8>): Array<Int8> {
    // The GCM tag follows the ciphertext in the key blob, with no additional authenticated data.
    ed data.        GCMModeCipher gcm = GCMBlockCipher.newInstance(AESEngine.newInstance())
    gcm.init(false, new AEADParameters(key, 128, iv))
    let cipherTextAndTag: Array<Int8> = Arrays.concatenate(encrypted, tag)
    let out: Array<Int8> = Array<Int8>(gcm.getOutputSize(cipherTextAndTag.size))
    try        {
            int len = gcm.processBytes(cipherTextAndTag, 0, cipherTextAndTag.size, out, 0);
            gcm.doFinal(out, len);
        }
    catch (InvalidCipherTextException e)        {
            throw new IllegalStateException("unable to decrypt OpenSSH private key (bad passphrase or corrupted key)");
        }
    return out
    }

    static public func decryptChaCha20Poly1305(keyIV: Array<Int8>, encrypted: Array<Int8>, tag: Array<Int8>): Array<Int8> {
    // 64-byte key split into two 32-byte ChaCha20 keys. The first (OpenSSH's "main" key) both
    // generates the Poly1305 key (ChaCha20 block 0) and encrypts the payload (ChaCha20 block 1
    // onwards); the second (the length key) is unused here as there is no additional
    // authenticated data. The nonce is the packet sequence number, which is zero here.
    ey) both block 1ditionalro here.        byte[] payloadKey = Arrays.copyOfRange(keyIV, 0, 32);        StreamCipher chacha = new ChaChaEngine();        chacha.init(false, new ParametersWithIV(new KeyParameter(payloadKey), new byte[8]));        byte[] block0 = new byte[64];        chacha.processBytes(block0, 0, block0.size, block0, 0);        byte[] polyKey = Array::copyOf(block0, 32);        Poly1305 poly1305 = new Poly1305();        poly1305.init(new KeyParameter(polyKey));        poly1305.update(encrypted, 0, encrypted.size);        byte[] computedTag = new byte[16];        poly1305.doFinal(computedTag, 0);        payloadKey.fill((byte)0);        polyKey.fill((byte)0);        block0.fill((byte)0);        if (!Arrays.constantTimeAreEqual(computedTag, tag))        {
            throw new IllegalStateException("unable to decrypt OpenSSH private key (bad passphrase or corrupted key)");
        }
    let out: Array<Int8> = Array<Int8>(encrypted.size)
    }

}