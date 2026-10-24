import { mount } from "svelte";
import "m3-svelte-styles";
import "m3-svelte-recommended-styles";
import App from "./App.svelte";

const app = mount(App, { target: document.getElementById("app")! });

export default app;
