// ExtensionType.cj — 自动翻译
// 源: org.bouncycastle.tls.ExtensionType
// 模块: bouncycastle::tls

class ExtensionType {

    static public func getName(extensionType: Int64): String {
    match (extensionType) {
        case server_name =>
        return "server_name"
        case max_fragment_length =>
        return "max_fragment_length"
        case client_certificate_url =>
        return "client_certificate_url"
        case trusted_ca_keys =>
        return "trusted_ca_keys"
        case truncated_hmac =>
        return "truncated_hmac"
        case status_request =>
        return "status_request"
        case user_mapping =>
        return "user_mapping"
        case client_authz =>
        return "client_authz"
        case server_authz =>
        return "server_authz"
        case cert_type =>
        return "cert_type"
        case supported_groups =>
        return "supported_groups"
        case ec_point_formats =>
        return "ec_point_formats"
        case srp =>
        return "srp"
        case signature_algorithms =>
        return "signature_algorithms"
        case use_srtp =>
        return "use_srtp"
        case heartbeat =>
        return "heartbeat"
        case application_layer_protocol_negotiation =>
        return "application_layer_protocol_negotiation"
        case status_request_v2 =>
        return "status_request_v2"
        case signed_certificate_timestamp =>
        return "signed_certificate_timestamp"
        case client_certificate_type =>
        return "client_certificate_type"
        case server_certificate_type =>
        return "server_certificate_type"
        case padding =>
        return "padding"
        case encrypt_then_mac =>
        return "encrypt_then_mac"
        case extended_master_secret =>
        return "extended_master_secret"
        case token_binding =>
        return "token_binding"
        case cached_info =>
        return "cached_info"
        case compress_certificate =>
        return "compress_certificate"
        case record_size_limit =>
        return "record_size_limit"
        case session_ticket =>
        return "session_ticket"
        case pre_shared_key =>
        return "pre_shared_key"
        case early_data =>
        return "early_data"
        case supported_versions =>
        return "supported_versions"
        case cookie =>
        return "cookie"
        case psk_key_exchange_modes =>
        return "psk_key_exchange_modes"
        case certificate_authorities =>
        return "certificate_authorities"
        case oid_filters =>
        return "oid_filters"
        case post_handshake_auth =>
        return "post_handshake_auth"
        case signature_algorithms_cert =>
        return "signature_algorithms_cert"
        case key_share =>
        return "key_share"
        case connection_id =>
        return "connection_id"
        case renegotiation_info =>
        return "renegotiation_info"
    }
    }

    static public func getText(extensionType: Int64): String {
    return getName(extensionType) + "(" + extensionType + ")"
    }

    static public func isRecognized(extensionType: Int64): Bool {
    match (extensionType) {
        case server_name =>
        case max_fragment_length =>
        case client_certificate_url =>
        case trusted_ca_keys =>
        case truncated_hmac =>
        case status_request =>
        case user_mapping =>
        case client_authz =>
        case server_authz =>
        case cert_type =>
        case supported_groups =>
        case ec_point_formats =>
        case srp =>
        case signature_algorithms =>
        case use_srtp =>
        case heartbeat =>
        case application_layer_protocol_negotiation =>
        case status_request_v2 =>
        case signed_certificate_timestamp =>
        case client_certificate_type =>
        case server_certificate_type =>
        case padding =>
        case encrypt_then_mac =>
        case extended_master_secret =>
        case token_binding =>
        case cached_info =>
        case compress_certificate =>
        case record_size_limit =>
        case session_ticket =>
        case pre_shared_key =>
        case early_data =>
        case supported_versions =>
        case cookie =>
        case psk_key_exchange_modes =>
        case certificate_authorities =>
        case oid_filters =>
        case post_handshake_auth =>
        case signature_algorithms_cert =>
        case key_share =>
        case connection_id =>
        case renegotiation_info =>
        return true
    }
    }

}