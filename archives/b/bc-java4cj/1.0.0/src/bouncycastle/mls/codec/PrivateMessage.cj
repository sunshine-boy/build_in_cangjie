// PrivateMessage.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.PrivateMessage
// 模块: bouncycastle::mls::codec

use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::mls::GroupKeySet
use bouncycastle::mls::KeyGeneration
use bouncycastle::mls::KeyScheduleEpoch
use bouncycastle::mls::TreeKEM::LeafIndex
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::util::Arrays
use std::io
use std::security

class PrivateMessage {

    static public func protect(auth: AuthenticatedContent, suite: MlsCipherSuite, keys: GroupKeySet, senderDataSecretBytes: Array<Int8>, paddingSize: Int64, rng: SecureRandom): PrivateMessage {
    // Get KeyGeneration from the secret tree
    ret tree        LeafIndex index = auth.content.sender.sender
    let contentType: ContentType = auth.content.contentType
    let reuseGuard: Array<Int8> = Array<Int8>(4)
    rng.nextBytes(reuseGuard)
    let keyGen: KeyGeneration = keys[contentType, index, reuseGuard]
    // Encrypt the content
    e content        byte[] contentPt = serializeContentPt(auth.content, auth.auth, paddingSize)
    let contentAAD: PrivateContentAAD = PrivateContentAAD(auth.content.group_id,            auth.content.epoch,            auth.content.contentType,            auth.content.authenticated_data)
    let contentCt: Array<Int8> = suite.getAEAD().seal(            keyGen.key,            keyGen.nonce,            MLSOutputStream.encode(contentAAD),            contentPt        )
    // Encrypt the sender data
    nder data        LeafIndex senderIndex = auth.content.sender.sender
    let senderDataPt: SenderData = SenderData(senderIndex,            keyGen.generation,            reuseGuard)
    let senderDataAAD: SenderDataAAD = SenderDataAAD(auth.content.group_id,            auth.content.epoch,            auth.content.contentType)
    let senderDataKeys: KeyGeneration = KeyScheduleEpoch.senderDataKeys(suite, senderDataSecretBytes.clone(), contentCt)
    let senderDataCt: Array<Int8> = suite.getAEAD().seal(            senderDataKeys.key,            senderDataKeys.nonce,            MLSOutputStream.encode(senderDataAAD),            MLSOutputStream.encode(senderDataPt)        )
    return new PrivateMessage(            auth.content.group_id,            auth.content.epoch,            auth.content.contentType,            auth.content.authenticated_data,            senderDataCt.clone(),            contentCt.clone()        )
    }

    public func unprotect(suite: MlsCipherSuite, keys: GroupKeySet, senderDataSecretBytes: Array<Int8>): AuthenticatedContent {
    // Decrypt and parse the sender data
    der data        KeyGeneration senderKeys = KeyScheduleEpoch.senderDataKeys(suite, senderDataSecretBytes.clone(), ciphertext.clone())
    let senderDataAAD: SenderDataAAD = SenderDataAAD(group_id, epoch, content_type)
    let senderDataPt: Array<Int8> = suite.getAEAD().open(            senderKeys.key,            senderKeys.nonce,            MLSOutputStream.encode(senderDataAAD),            encrypted_sender_data        )
    let senderData: SenderData = (MLSInputStream.decode(senderDataPt, SenderData.class) as SenderData)
    //Cannot Process Message from self!
    rom self!        if (!keys.hasLeaf(senderData.sender))        {
            return null;
        }
    // Decrypt the content
    e content        KeyGeneration contentKeys = keys[content_type, senderData.sender, senderData.generation, senderData.reuseGuard]
    let contentAAD: PrivateContentAAD = PrivateContentAAD(group_id, epoch, content_type, authenticated_data)
    let contentPtBytes: Array<Int8> = suite.getAEAD().open(            contentKeys.key,            contentKeys.nonce,            MLSOutputStream.encode(contentAAD),            ciphertext        )
    keys.erase(content_type, senderData.sender, senderData.generation)
    // Parse Content
    e Content        FramedContent content = new FramedContent(            group_id,            epoch,            Sender.forMember(senderData.sender),            authenticated_data,            null,            content_type,            null,            null        )
    let auth: FramedContentAuthData = FramedContentAuthData(content_type,            null,            null)
    deserializeContentPt(contentPtBytes, content, auth)
    return AuthenticatedContent(WireFormat.mls_private_message,            content,            auth)
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(group_id)
    stream.write(epoch)
    stream.write(content_type)
    stream.writeOpaque(authenticated_data)
    stream.writeOpaque(encrypted_sender_data)
    stream.writeOpaque(ciphertext)
    }

    public func deserializeContentPt(contentPt: Array<Int8>, content: FramedContent, auth: FramedContentAuthData) {
    let stream: MLSInputStream = MLSInputStream(contentPt)
    match (content_type)        {
        case APPLICATION:
            content.application_data = stream.readOpaque();
            break;
        case PROPOSAL:
            content.proposal = (Proposal)stream.read(Proposal.class);
            break;
        case COMMIT:
            content.commit = (Commit)stream.read(Commit.class) {
    }
    auth.signature = stream.readOpaque()
    match (content_type)        {
        case APPLICATION:
        case PROPOSAL:
            break;
        case COMMIT:
            auth.confirmation_tag = stream.readOpaque() {
    }
    //TODO: read padding?
    }

    static public func serializeContentPt(content: FramedContent, auth: FramedContentAuthData, paddingSize: Int64): Array<Int8> {
    let stream: MLSOutputStream = MLSOutputStream()
    match (content.contentType)        {
        case APPLICATION:
            stream.writeOpaque(content.application_data);
            break;
        case PROPOSAL:
            stream.write(content.proposal);
            break;
        case COMMIT:
            stream.write(content.commit) {
    }
    stream.writeOpaque(auth.signature)
    match (content.contentType)        {
        case APPLICATION:
        case PROPOSAL:
            break;
        case COMMIT:
            stream.writeOpaque(auth.confirmation_tag) {
    }
    return Arrays.concatenate(stream.toByteArray(), new byte[paddingSize])
    }

}