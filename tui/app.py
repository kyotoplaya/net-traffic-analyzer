from textual.app import App
from textual.widgets import TabbedContent, TabPane, Header, Footer, DataTable, Button, Tree


class NetworkAnalyzer(App):
    TITLE = "Network Traffic Analyzer"

    def compose(self):
        yield Header()
        with TabbedContent():
            with TabPane("Devices", id="devices"):
                yield DataTable()
            with TabPane("Attacks", id="attacks"):
                yield DataTable()
            with TabPane("Scanner", id="scanner"):
                yield Button("Scan Now")
            with TabPane("Network Map", id="map"):
                yield Tree("Network")
        yield Footer()


if __name__ == "__main__":
    app = NetworkAnalyzer()
    app.run()
