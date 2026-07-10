// MLSMessage.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.MLSMessage
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::TreeKEM::LeafIndex
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::util::Pack
use std::io

class MLSMessage {

    static public func externalProposal(suite: MlsCipherSuite, groupID: Array<Int8>, epoch: Int64, proposal: Proposal, signerIndex: Int64, sigSk: Array<Int8>): MLSMessage {
    match (proposal.getProposalType())        {
        case ADD:
        case REMOVE:
        case PSK:
        case REINIT:
        case GROUP_CONTEXT_EXTENSIONS:
            break;
        case EXTERNAL_INIT:
        case UPDATE:
        default:
            throw new Exception("External proposal has invalid type") {
    }
    let content: FramedContent = FramedContent.proposal(            groupID,            epoch,            Sender.forExternal(signerIndex),            new byte[0],            MLSOutputStream.encode(proposal)        )
    let auth: AuthenticatedContent = AuthenticatedContent.sign(            WireFormat.mls_public_message,            content,            suite,            sigSk,            new byte[0]        )
    let message: MLSMessage = MLSMessage(WireFormat.mls_public_message)
    message.publicMessage = PublicMessage.protect(auth, suite, new byte[0], new byte[0])
    return message
    }

    static public func keyPackage(keyPackage: KeyPackage): MLSMessage {
    let message: MLSMessage = MLSMessage(WireFormat.mls_key_package)
    message.version = ProtocolVersion.mls10
    message.wireFormat = WireFormat.mls_key_package
    message.keyPackage = keyPackage
    return message
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(version)
    stream.write(wireFormat)
    match (wireFormat)        {

        case RESERVED:
            break;
        case mls_public_message:
            stream.write(publicMessage);
            break;
        case mls_private_message:
            stream.write(privateMessage);
            break;
        case mls_welcome:
            stream.write(welcome);
            break;
        case mls_group_info:
            stream.write(groupInfo);
            break;
        case mls_key_package:
            stream.write(keyPackage) {
    }
    }

    public func getContentType(): ContentType {
    match (wireFormat)        {
        case mls_public_message:
            return publicMessage.content.getContentType() {
        case mls_private_message =>
        return privateMessage.content_type
        case mls_welcome =>
        case mls_group_info =>
        case mls_key_package =>
    }
    return null
    }

    public func getCipherSuite(): MlsCipherSuite {
    match (wireFormat) {
        case mls_public_message =>
        case mls_private_message =>
        case mls_group_info =>
        case mls_welcome =>
        return welcome.suite
        case mls_key_package =>
        return keyPackage.suite
    }
    return null
    }

    public func getEpoch(): Int64 {
    match (wireFormat) {
        case mls_public_message =>
        return publicMessage.content.epoch
        case mls_private_message =>
        return privateMessage.epoch
        case mls_welcome =>
        case mls_group_info =>
        case mls_key_package =>
    }
    }

}