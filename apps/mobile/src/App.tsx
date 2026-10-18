import { useCallback, useEffect, useReducer, useState } from "react";
import { Alert, Button, FlatList, Pressable, SafeAreaView, StyleSheet, Switch, Text, TextInput, View } from "react-native";
import * as DocumentPicker from "expo-document-picker";
import * as FileSystem from "expo-file-system";
import * as Sharing from "expo-sharing";
import type { DecryptedItem, RawItem } from "@vnas/core";
import { biometricUnlock, lock, signIn, type MobileSession } from "./state";
import { canUseBiometrics } from "./secure";

type Tab = "drive" | "notes" | "vault";

export default function App() {
  const [s, setS] = useState<MobileSession | null>(null);
  const [, tick] = useReducer((x: number) => x + 1, 0);
  useEffect(() => { void biometricUnlock(tick).then((x) => x && setS(x)).catch(() => {}); }, []);
  if (!s) return <Login onReady={setS} onChange={tick} />;
  return <Main s={s} onLock={() => { void lock(); setS(null); }} />;
}

function Login({ onReady, onChange }: { onReady: (s: MobileSession) => void; onChange: () => void }) {
  const [server, setServer] = useState("https://");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [bio, setBio] = useState(true);
  const [busy, setBusy] = useState(false);
  async function go() {
    setBusy(true);
    try {
      const mfa = () => new Promise<string>((resolve) => Alert.prompt?.("Two-factor code", "Enter the 6-digit code", (c) => resolve(c)) ?? resolve(""));
      onReady(await signIn(server, email, password, mfa, bio && (await canUseBiometrics()), onChange));
    } catch (e) { Alert.alert("Sign-in failed", (e as Error).message); } finally { setBusy(false); }
  }
  return (
    <SafeAreaView style={st.page}>
      <Text style={st.h1}>vNAS</Text>
      <TextInput style={st.input} placeholder="Server URL" autoCapitalize="none" value={server} onChangeText={setServer} />
      <TextInput style={st.input} placeholder="Email" autoCapitalize="none" keyboardType="email-address" value={email} onChangeText={setEmail} />
      <TextInput style={st.input} placeholder="Password" secureTextEntry value={password} onChangeText={setPassword} />
      <View style={st.row}><Text>Unlock with Face ID / fingerprint next time</Text><Switch value={bio} onValueChange={setBio} /></View>
      <Button title={busy ? "Deriving keys…" : "Sign in"} onPress={go} disabled={busy} />
    </SafeAreaView>
  );
}

function Main({ s, onLock }: { s: MobileSession; onLock: () => void }) {
  const [tab, setTab] = useState<Tab>("drive");
  const [items, setItems] = useState<DecryptedItem<any>[]>([]);
  const space = s.spaces.find((x) => x.kind === tab && x.ownerId === s.client.userId);

  const load = useCallback(async () => {
    if (!space) return;
    const raw: RawItem[] = (await s.store.itemsInSpace(space.id)).filter((r) => !r.deletedAt);
    setItems(raw.map((r) => { try { return s.client.decrypt(r); } catch { return null; } }).filter(Boolean) as DecryptedItem<any>[]);
  }, [s, space]);
  useEffect(() => { void load(); const t = setInterval(load, 3000); return () => clearInterval(t); }, [load]);

  async function add() {
    if (!space) return;
    if (tab === "drive") {
      const pick = await DocumentPicker.getDocumentAsync({ copyToCacheDirectory: true });
      if (pick.canceled) return;
      const f = pick.assets[0]!;
      const b64 = await FileSystem.readAsStringAsync(f.uri, { encoding: FileSystem.EncodingType.Base64 });
      const { create, commit } = await s.client.prepareFile(space.id, f.name, new Uint8Array(Buffer.from(b64, "base64")), { mime: f.mimeType ?? undefined });
      if (create) await s.engine.enqueue(create);
      await s.engine.enqueue(commit);
    } else if (tab === "notes") {
      await s.engine.enqueue(s.client.prepareCreate(space.id, "note", { name: "New note" }, { format: "markdown", body: "" }));
    }
    void load();
  }

  async function open(it: DecryptedItem<any>) {
    if (it.raw.kind === "file") {
      const data = await s.client.downloadFile(it.raw);
      const path = `${FileSystem.cacheDirectory}${encodeURIComponent(it.meta.name)}`;
      await FileSystem.writeAsStringAsync(path, Buffer.from(data).toString("base64"), { encoding: FileSystem.EncodingType.Base64 });
      await Sharing.shareAsync(path); // decrypted copy lives only in the app cache
    } else if (it.raw.kind === "secret") {
      Alert.alert(it.meta.name, `User: ${it.payload?.fields.username?.value ?? ""}`, [{ text: "Copy password", onPress: () => { /* Clipboard + auto-clear */ } }, { text: "Close" }]);
    } else if (it.raw.kind === "note") {
      Alert.alert(it.meta.name, it.payload?.body?.slice(0, 1000) || "(empty)");
    }
  }

  return (
    <SafeAreaView style={st.page}>
      <View style={st.row}>
        {(["drive", "notes", "vault"] as Tab[]).map((t) => <Button key={t} title={t} onPress={() => setTab(t)} color={tab === t ? "#1f6feb" : "#888"} />)}
        <Button title="Lock" onPress={onLock} />
      </View>
      <Text style={st.muted}>{s.engine.online ? "Online" : "Offline — changes are queued"}</Text>
      <FlatList data={items} keyExtractor={(i) => i.raw.id} renderItem={({ item }) => (
        <Pressable style={st.item} onPress={() => void open(item)}>
          <Text style={st.itemTitle}>{item.raw.kind === "folder" ? "📁 " : ""}{item.meta.name}</Text>
          <Text style={st.muted}>{new Date(item.raw.updatedAt * 1000).toLocaleString()}</Text>
        </Pressable>
      )} />
      {tab !== "vault" && <Button title={tab === "drive" ? "Upload file" : "New note"} onPress={add} />}
    </SafeAreaView>
  );
}

const st = StyleSheet.create({
  page: { flex: 1, padding: 16, gap: 8 },
  h1: { fontSize: 28, fontWeight: "700", marginVertical: 24 },
  input: { borderWidth: 1, borderColor: "#d0d7de", borderRadius: 8, padding: 10 },
  row: { flexDirection: "row", alignItems: "center", justifyContent: "space-between", gap: 8 },
  item: { paddingVertical: 12, borderBottomWidth: StyleSheet.hairlineWidth, borderColor: "#d0d7de" },
  itemTitle: { fontSize: 16 },
  muted: { color: "#656d76", fontSize: 12 },
});
