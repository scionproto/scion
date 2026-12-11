# One recording rule per dashboard query, for promtool to check.
# The variables are replaced by values that keep the queries valid.
{
  groups: [
    .[] | {
      name: .uid,
      rules: [
        .panels[] | ., .panels[]? | .targets[]? | {
          record: "dashboard_query",
          expr: (
            .expr
            | gsub("\\$__rate_interval"; "5m")
            | gsub("\\$__range"; "1h")
            | gsub("\\$\\{?[a-z_]+\\}?"; ".*")
          )
        }
      ]
    }
  ]
}
