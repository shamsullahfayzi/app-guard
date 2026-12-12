# Troubleshooting

Run dotnet --list-sdks if the build reports a missing SDK. Installed runtimes alone are insufficient. An SDK at .tools/dotnet/dotnet.exe is picked up by the build script. Package restore requires the configured NuGet feed or a populated trusted cache. Keep firewall services enabled. Record failures in TEST_RESULTS.md with sanitized output.
