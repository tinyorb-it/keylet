import { mount } from "svelte";
import App from "./App.svelte";
import { trackInput } from "./motion.ts";

trackInput();
mount(App, { target: document.body });
