use std::io::{self, Write};

use entrox_core::registry::{Operation, OPERATIONS};

use crate::tty::visible;

pub(super) fn list(mut output: impl Write) -> io::Result<()> {
    for operation in OPERATIONS {
        let spec = operation.spec();
        writeln!(
            output,
            "{}\t{}\t{}",
            visible(spec.id),
            visible(spec.category.as_str()),
            visible(spec.summary)
        )?;
    }
    output.flush()
}

pub(super) fn explain(mut output: impl Write, operation: Operation) -> io::Result<()> {
    let spec = operation.spec();
    writeln!(
        output,
        "{} ({}): {}",
        visible(spec.id),
        visible(spec.category.as_str()),
        visible(spec.summary)
    )?;
    writeln!(output, "{}", visible(spec.description))?;
    if !spec.aliases.is_empty() {
        writeln!(output, "Aliases: {}", visible(&spec.aliases.join(", ")))?;
    }
    for direction in spec.directions {
        let access = if direction.streamable {
            "streaming"
        } else {
            "non-streaming"
        };
        writeln!(
            output,
            "{}: {} -> {} ({access}, {})",
            visible(direction.name),
            visible(direction.input),
            visible(direction.output),
            visible(direction.security.as_str()),
        )?;
        if let Some(recipe) = &direction.recipe {
            write!(output, "  Recipe: {}", visible(recipe.name))?;
            if !recipe.aliases.is_empty() {
                write!(
                    output,
                    " (aliases: {})",
                    visible(&recipe.aliases.join(", "))
                )?;
            }
            writeln!(output)?;
        }
    }
    output.flush()
}
