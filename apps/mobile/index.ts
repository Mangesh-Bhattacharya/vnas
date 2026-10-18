import "react-native-get-random-values"; // crypto.getRandomValues backed by the OS CSPRNG
import { Buffer } from "buffer";
(globalThis as any).Buffer ??= Buffer;
import { registerRootComponent } from "expo";
import "./src/backgroundSync"; // registers the background task at startup
import App from "./src/App";

registerRootComponent(App);
