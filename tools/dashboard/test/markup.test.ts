// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { executive, textOf } from "./markup";

describe("textOf", () => {
  it("drops tags and React's comments, adds no space of its own, and reads entities", () => {
    expect(textOf('<p>a<!-- -->b <b class="x">c</b>. d&#x27;s &quot;e&quot; &lt;f&gt; &amp;amp;</p>')).toBe(
      'ab c. d\'s "e" <f> &amp;',
    );
  });
});

describe("executive", () => {
  it("removes a technical-only element up to its own end, past nested ones of the same name", () => {
    const html =
      '<div class="a"><div class="x technical-only y">one<div>two</div><div/>three</div>four</div><div>five</div>';
    expect(executive(html)).toBe('<div class="a">four</div><div>five</div>');
  });

  it("removes a self-closing or void element by its tag alone", () => {
    expect(executive('a<span class="technical-only"/>b<input class="technical-only">c')).toBe("abc");
  });

  it("removes every one, a technical-only one inside another included", () => {
    const html =
      '<p class="technical-only">a</p>b<ul class="technical-only"><li class="technical-only">c</li></ul>d';
    expect(executive(html)).toBe("bd");
  });

  it("keeps markup that only looks like it", () => {
    const html =
      '<div class="not-technical-only">a</div><div data-class="technical-only">b</div><p>technical-only</p>';
    expect(executive(html)).toBe(html);
  });
});
