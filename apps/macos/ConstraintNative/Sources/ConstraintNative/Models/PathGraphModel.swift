struct PathGraphModel {
  struct Node: Equatable {
    let id: String
    let sequence: Int
    let type: String
    let action: String
  }

  struct Edge: Equatable {
    let from: String
    let to: String
    let kind: String
  }

  let nodes: [Node]
  let edges: [Edge]
  let groups: [String: Int]

  init(events: [PathEvent]) {
    nodes = events.map { Node(id: $0.eventId, sequence: $0.sequence, type: $0.type, action: $0.action) }
    edges = zip(events, events.dropFirst()).map { previous, current in
      Edge(from: previous.eventId, to: current.eventId, kind: current.previousSignature == previous.signature ? "signature" : "sequence")
    }
    groups = events.reduce(into: [String: Int]()) { counts, event in
      counts[event.type, default: 0] += 1
    }
  }
}
