package authz

default allow := false

allow if {
  input.table == "todos"
  input.filters.owner == sprintf("eq.%v", [input.jwt.id])
}

allow if {
    has_admin
}

has_admin if {
    o := pg.get("users","role","name",input.jwt.id)
    o[_].role == "admin"
}
