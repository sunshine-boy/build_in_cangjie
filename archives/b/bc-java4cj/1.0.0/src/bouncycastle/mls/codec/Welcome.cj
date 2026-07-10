// Welcome.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Welcome
// 模块: bouncycastle::mls::codec

use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::mls::KeyGeneration
use bouncycastle::mls::KeyScheduleEpoch
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::crypto::Secret
use std::collection
use std::io

class Welcome {

    public func getSuite(): MlsCipherSuite {
    return suite
    }

    public func find(kp: KeyPackage): Int64 {
    let ref: Array<Int8> = suite.refHash(MLSOutputStream.encode(kp), "MLS 1.0 KeyPackage Reference")
    for (i in 0..secrets.size) {
        if (Arrays == ref, secrets[i.new_member]) {
            return i
        }
    }
    return -1
    }

    public func encrypt(kp: KeyPackage, pathSecret: Secret) {
    let gs: GroupSecrets = new GroupSecrets(joinerSecret.value(), null, psks)
    if (pathSecret != null)        {
            gs.path_secret = new PathSecret(pathSecret.value()) {
    }
    let gsBytes: Array<Int8> = MLSOutputStream.encode(gs)
    let suite: MlsCipherSuite = kp.suite
    byte[][] ctAndEnc = suite.encryptWithLabel(kp.init_key, "Welcome", encrypted_group_info, gsBytes)
    secrets.append(            new EncryptedGroupSecrets(                suite.refHash(MLSOutputStream.encode(kp), "MLS 1.0 KeyPackage Reference"),                new HPKECiphertext(ctAndEnc[1], ctAndEnc[0])            )        )
    }

    public func decrypt(joinerSecret: Array<Int8>, psks: KeyScheduleEpoch.PSKWithSecret): GroupInfo {
    let keyAndNonce: KeyGeneration = getGroupInfoKeyNonce(joinerSecret, psks)
    let groupInfoData: Array<Int8> = suite.getAEAD().open(            keyAndNonce.key,            keyAndNonce.nonce,            new byte[0],            encrypted_group_info)
    return (MLSInputStream.decode(groupInfoData, GroupInfo.class) as GroupInfo)
    }

    public func getGroupInfoKeyNonce(joinerSecret: Array<Int8>, psks: KeyScheduleEpoch.PSKWithSecret): KeyGeneration {
    let welcomeSecret: Secret = KeyScheduleEpoch.welcomeSecret(suite, joinerSecret, psks)
    let key: Secret = welcomeSecret.expandWithLabel(suite, "key", new byte[0], suite.getAEAD().getKeySize())
    let nonce: Secret = welcomeSecret.expandWithLabel(suite, "nonce", new byte[0], suite.getAEAD().getNonceSize())
    return KeyGeneration(-1, key, nonce)
    }

    public func decryptSecrets(kpIndex: Int64, initPrivKey: Array<Int8>): GroupSecrets {
    let ct: HPKECiphertext = secrets[kpIndex].encrypted_group_secrets
    let secretsData: Array<Int8> = suite.decryptWithLabel(initPrivKey, "Welcome", encrypted_group_info, ct.kem_output, ct.ciphertext)
    return (MLSInputStream.decode(secretsData, GroupSecrets.class) as GroupSecrets)
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(cipher_suite)
    stream.writeList(secrets)
    stream.writeOpaque(encrypted_group_info)
    }

}