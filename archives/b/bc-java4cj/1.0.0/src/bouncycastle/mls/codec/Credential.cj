// Credential.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Credential
// 模块: bouncycastle::mls::codec

use std::collection
use std::io

class Credential {

    public func getCredentialType(): CredentialType {
    return credentialType
    }

    public func getIdentity(): Array<Int8> {
    return identity
    }

    static public func forBasic(identity: Array<Int8>): Credential {
    return new Credential(CredentialType.basic, identity, ArrayList())
    }

    public func writeTo(stream: MLSOutputStream) {
    if (Grease.isGrease(credentialType.value) == -1)        {
            stream.write(credentialType) {
    }
    else        {
            //TODO: check if we write grease values or not
        }
    match (credentialType)        {
        case basic:
            stream.writeOpaque(identity);
            break;
        case x509:
            stream.writeList(certificates) {
    }
    }

}