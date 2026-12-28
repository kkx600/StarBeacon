// Package buildinfo 提供由构建流程注入的版本信息。
package buildinfo

var Version = "dev"
var Commit = "unknown"

// RulesKey 是内置规则文件的正文密钥，由发布私钥派生并在正式构建时写入。开发构建为空。
var RulesKey = ""
