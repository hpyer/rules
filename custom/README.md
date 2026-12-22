# 手动规则目录（`custom/`）

除了在 [`config/overrides.yaml`](../config/overrides.yaml) 中配置少量微调外，你也可以直接在此目录下放置 `.list` 文本文件进行大批量手动维护（二者会自动合并生效）：

- `custom/add/<GroupName>.list`：向 `<GroupName>` 分组追加规则（如果分组不存在会自动创建）。
- `custom/remove/<GroupName>.list`：从 `<GroupName>` 分组中移除匹配的规则。
- `custom/global_remove.list`：从所有分组中全局排除匹配的规则。

每行一条规则，`#` 开头为注释，支持 `DOMAIN,xxx`、`DOMAIN-SUFFIX,xxx`、`DOMAIN-KEYWORD,xxx`、`IP-CIDR,xxx`、`+.xxx`、裸域名及裸 IP/CIDR。
