// Sender.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Sender
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::TreeKEM::LeafIndex
use std::io

class Sender {

    public func getSenderType(): SenderType {
    return senderType
    }

    public func getSender(): LeafIndex {
    return sender
    }

    public func getSenderIndex(): Int64 {
    return sender_index
    }

    static public func forNewMemberCommit(): Sender {
    return Sender(SenderType.NEW_MEMBER_COMMIT, null, -1)
    }

    static public func forNewMemberProposal(): Sender {
    return Sender(SenderType.NEW_MEMBER_PROPOSAL, null, -1)
    }

    static public func forMember(sender: LeafIndex): Sender {
    return Sender(SenderType.MEMBER, sender, -1)
    }

    static public func forExternal(senderIndex: Int64): Sender {
    return Sender(SenderType.EXTERNAL, null, senderIndex)
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(senderType)
    match (senderType)        {
        case MEMBER:
            stream.write(sender);
            break;
        case EXTERNAL:
            stream.write(sender_index) {
        case NEW_MEMBER_PROPOSAL =>
        case NEW_MEMBER_COMMIT =>
    }
    }

}