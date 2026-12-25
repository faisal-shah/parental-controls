# Khan Academy, signed out: what "works" means

A domain list passes only if every item passes in a fresh browser profile.

## Core

| # | Item | Passes when |
|---|---|---|
| 1 | Search | Typing a term in the site's search box produces a results page with links to Khan Academy content, and one of them opens. |
| 2 | Open a lesson | From a course page, a lesson opens and shows its title and the unit's list of lessons. |
| 3 | Play a video | The video's playback position advances at least 10 s, with decoded picture (non-zero width) and no player error. |
| 4 | Answer an exercise | A question renders with all its text and graphics, a correct answer is entered, Check reports it correct, and the next question appears. |

## Coverage (content that can use different domains)

| # | Item | Passes when |
|---|---|---|
| 5 | Home and course pages | Styles, fonts and images load; no broken images. |
| 6 | Exercise with a drawn graph or figure | The figure is drawn (no broken or missing image). |
| 7 | Hint | Asking for a hint shows hint text. |
| 8 | Article | An article's body text and figures render. |
| 9 | Computer programming | The code editor loads and its output preview runs the program. |

## Programming pages (`lab/crawl.py`)

| Page | Passes when |
|---|---|
| Talk-through | The narration plays and the code on screen changes. |
| Challenge, project | A program typed into the editor runs: a JavaScript drawing, an HTML heading, a SQL query, or jQuery code that changes the page. |

## Out of scope (signed out)

Login and sign up (including Google, Apple, Facebook and Clever sign-in),
saved progress, classes, Khanmigo, donations, the mobile apps.
