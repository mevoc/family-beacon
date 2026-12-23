package se.mevoc.beacon

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** English and Swedish are kept in step (CLAUDE.md, Conventions). */
class StringsParityTest {
    private fun strings(folder: String): Map<String, String> {
        val nodes = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(File("src/main/res/$folder/strings.xml"))
            .getElementsByTagName("string")
        return (0 until nodes.length).map { nodes.item(it) }
            .filter { it.attributes.getNamedItem("translatable")?.nodeValue != "false" }
            .associate { it.attributes.getNamedItem("name").nodeValue to it.textContent }
    }

    private val english = strings("values")
    private val swedish = strings("values-sv")

    @Test
    fun `both languages have the same strings`() = assertEquals(english.keys, swedish.keys)

    @Test
    fun `a string takes the same values in both`() {
        val placeholder = Regex("%\\d+\\$[a-z]")
        for ((name, text) in english) {
            fun found(s: String) = placeholder.findAll(s).map { it.value }.toList().sorted()
            assertEquals(name, found(text), found(swedish.getValue(name)))
        }
    }
}
