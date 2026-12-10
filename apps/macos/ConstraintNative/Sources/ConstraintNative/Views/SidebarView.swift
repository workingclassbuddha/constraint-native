import SwiftUI

struct SidebarView: View {
  @Binding var selection: ConsoleSection?

  var body: some View {
    List(selection: $selection) {
      ForEach(ConsoleSection.allCases) { section in
        Label(section.rawValue, systemImage: section.systemImage)
          .tag(section)
      }
    }
    .listStyle(.sidebar)
    .navigationTitle("Constraint Native")
  }
}
