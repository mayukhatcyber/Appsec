import "./globals.css";

export const metadata = {
  title: "Supply Chain Attack Detector | Real-Time Code Scanner",
  description:
    "Real-time scanner for suspicious bash scripts and code patterns, plus supply chain attack education and mitigation guidance."
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
