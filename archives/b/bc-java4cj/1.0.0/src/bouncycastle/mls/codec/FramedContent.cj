// FramedContent.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.FramedContent
// 模块: bouncycastle::mls::codec

use std::io

class FramedContent {

    public func getProposal(): Proposal {
    return proposal
    }

    public func getCommit(): Commit {
    return commit
    }

    public func getSender(): Sender {
    return sender
    }

    public func getGroupID(): Array<Int8> {
    return group_id
    }

    public func getEpoch(): Int64 {
    return epoch
    }

    public func getContentType(): ContentType {
    return contentType
    }

    public func getAuthenticated_data(): Array<Int8> {
    return authenticated_data
    }

    public func getContentBytes(): Array<Int8> {
    match (contentType)        {

        case APPLICATION:
            return application_data;
        case PROPOSAL:
            return MLSOutputStream.encode(proposal);
        case COMMIT:
            return MLSOutputStream.encode(commit) {
    }
    }

    static public func rawContent(group_id: Array<Int8>, epoch: Int64, sender: Sender, authenticated_data: Array<Int8>, content_type: ContentType, contentBytes: Array<Int8>): FramedContent {
    match (content_type)        {
        case APPLICATION:
            return application(group_id, epoch, sender, authenticated_data, contentBytes);
        case PROPOSAL:
            return proposal(group_id, epoch, sender, authenticated_data, contentBytes);
        case COMMIT:
            return commit(group_id, epoch, sender, authenticated_data, contentBytes) {
    }
    return null
    }

    static public func application(group_id: Array<Int8>, epoch: Int64, sender: Sender, authenticated_data: Array<Int8>, application_data: Array<Int8>): FramedContent {
    return FramedContent(group_id, epoch, sender, authenticated_data, application_data, ContentType.APPLICATION, null, null)
    }

    static public func proposal(group_id: Array<Int8>, epoch: Int64, sender: Sender, authenticated_data: Array<Int8>, proposal: Array<Int8>): FramedContent {
    return new FramedContent(group_id, epoch, sender, authenticated_data, null, ContentType.PROPOSAL, (Proposal)MLSInputStream.decode(proposal, Proposal.class), null)
    }

    static public func commit(group_id: Array<Int8>, epoch: Int64, sender: Sender, authenticated_data: Array<Int8>, commit: Array<Int8>): FramedContent {
    return new FramedContent(group_id, epoch, sender, authenticated_data, null, ContentType.COMMIT, null, (Commit)MLSInputStream.decode(commit, Commit.class))
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeOpaque(group_id)
    stream.write(epoch)
    stream.write(sender)
    stream.writeOpaque(authenticated_data)
    stream.write(contentType)
    match (contentType)        {
        case RESERVED:
            break;
        case APPLICATION:
            stream.writeOpaque(application_data);
            break;
        case PROPOSAL:
            stream.write(proposal);
            break;
        case COMMIT:
            stream.write(commit) {
    }
    }

}