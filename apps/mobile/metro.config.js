// The shared core imports "libsodium-wrappers-sumo" (WASM). On mobile we
// substitute react-native-libsodium, which wraps the native libsodium C
// library with the same JavaScript API — same algorithms, native speed.
const { getDefaultConfig } = require("expo/metro-config");
const path = require("path");

const config = getDefaultConfig(__dirname);
config.watchFolders = [path.resolve(__dirname, "../..")];
config.resolver.nodeModulesPaths = [path.resolve(__dirname, "node_modules"), path.resolve(__dirname, "../../node_modules")];
config.resolver.extraNodeModules = { "libsodium-wrappers-sumo": require.resolve("react-native-libsodium") };
module.exports = config;
