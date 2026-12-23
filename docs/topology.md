# Compare a declared topology with the code

A deployment declares which services may talk to each other. Threatmap shows which calls the code makes. Pass the declaration as a JSON file to compare the two.

```nu
threatmap flows --repo shop=. --check --topology topology.json
threatmap report --repo shop=. --topology topology.json | save report.json
threatmap diagram --repo shop=. --topology topology.json --out diagrams
```

The comparison is information. It adds no finding and changes no exit code or gate verdict. Write a [rule](checks.md) for a boundary you want to enforce.

## The file

The format is `threatmap.topology/v1`, described by [topology.v1.json](schemas/topology.v1.json). It names no deployment tool, so convert your own manifests to it.

```json
{
  "schema": "threatmap.topology/v1",
  "elements": [
    { "id": "public", "kind": "entry_point", "graph_name": "public-gateway" },
    { "id": "store", "kind": "service", "graph_name": "storefront", "repo": "shop" },
    { "id": "orders", "kind": "service" },
    { "id": "orders-db", "kind": "data_store", "source": "platform/orders.json" }
  ],
  "connections": [
    { "id": "open-store", "from": "public", "to": "store" },
    { "id": "place-order", "from": "store", "to": "orders", "methods": ["POST"], "paths": ["/orders", "/orders/{id}"] },
    { "id": "order-rows", "from": "orders", "to": "orders-db", "protocol": "tcp", "port": 5432 }
  ]
}
```

An element is a `service`, an `entry_point`, a `data_store` or an `external_system`. Threatmap looks for a service by its ID in the graph and for an entry point by its gateway name. Set `graph_name` when that name differs from `id`. Set `repo` when several loaded repositories use the same name.

`methods` and `paths` limit a connection to some requests. In a path, `{name}` is one segment and a final `{...name}` is any number of segments. `source` is free text that says where the entry is declared.

Threatmap exits `2` on an unknown field or version, a repeated ID or a connection to an unknown element. The message names the entry.

## The groups

| Group | Meaning |
| --- | --- |
| `matched` | At least one call or gateway exposure is within the declared connection. |
| `declared_only` | Threatmap found no call for the connection. |
| `code_only` | A call between two services, or a gateway exposure, that no connection covers. |
| `not_comparable` | The graph cannot decide. `reason` says why. |

`declared_only` does not prove that access is unused. Threatmap sees only the calls its [extraction rules](interface-graph.md) recognize. ACL allowances, imports and module ownership do not count as calls. Calls inside one service are left out unless a connection declares them.

| Reason | Why the relationship is not comparable |
| --- | --- |
| `data_store`, `external_system` | The graph has no nodes for these elements. |
| `entry_point_target` | The connection leads to an entry point. The graph records what gateways expose, not who calls them. |
| `not_in_graph` | No loaded graph holds code of the service, or the gateway. |
| `ambiguous_name` | Several repositories use the name, or two elements name the same service. |
| `transport_unknown` | The call fits the connection, but the connection declares a protocol or port. The graph holds neither. |
| `request_unknown` | The route's method or path template does not show whether the request is within `methods` and `paths`. |
| `ambiguous_caller` | The call is in shared code that no service or several services import. |
| `unknown_callee` | No single route is known for the request. |
| `unresolved_call` | Threatmap could not read the call or the route table entry. |

A call that Threatmap cannot assign has its own entry. A connection it could belong to is also not comparable, unless another call matches it.

A connection that declares `protocol` or `port` never matches. Threatmap keeps both in the output and cites the calls that fit the rest of the connection. If no call fits its services, methods and paths, the connection is still `declared_only`. Leave the two fields out to compare services, methods and paths alone.

`complete` is `false` when a repository has skipped files or no interface graph. `gaps` then says which, and every group may miss relationships.

With `report --base` or two saved graphs, the comparison covers head. In a diagram, the file applies to both revisions.
