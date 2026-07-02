package markdown4cj_core

import markdown4cj_parser.parser.{AstNode, NodeType}

// CoreProps — 移植自 CoreProps.java
// 定义渲染过程中使用的属性键

public class CoreProps {
    public static let HEADING_LEVEL: String = "heading_level"
    public static let LIST_ITEM_TYPE: String = "list_item_type"
    public static let ORDERED_LIST_NUMBER: String = "ordered_list_number"
    public static let BULLET_LIST_LEVEL: String = "bullet_list_level"
    public static let CODE_BLOCK_INFO: String = "code_block_info"
    public static let LINK_DESTINATION: String = "link_destination"
    public static let PARAGRAPH_IS_TIGHT: String = "paragraph_is_tight"
    public static let IMAGE_DESTINATION: String = "image_destination"
    public static let IMAGE_LINK: String = "image_is_link"
}

// ListItemType 枚举
public enum ListItemType {
    | Bullet
    | Ordered
}
